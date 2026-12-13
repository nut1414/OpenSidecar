"""Single coordinated Companion PIN setup over USB; DPAPI input/storage only."""
import argparse,base64,json,platform,time,uuid,hashlib,sys
from binascii import unhexlify
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]/'artifacts/auth-session/probe-dependencies'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_setup_probe import SetupEndpoint
from companion_auth import derive,pack_tlv,unpack_tlv
from companion_verify_probe import VerifyEndpoint
from credential_store import CredentialStore,dpapi
from rp_enroll import opack,peer_proof
from rp_srp_proof import SrpProof
from opack_inspect import decode, encode as opack
from ncm_tcp_probe import ACK,RST,MASK,tcp_frame
from native_usb import UsbSession
from ncm_ipv6_probe import run
from windows_pairing_identity import parse_mac,read_windows_pairing_macs


def wire(fields,x,*,auth_type=None):
    pd=pack_tlv(fields)
    if len(pd)>4092:raise ValueError('Setup payload budget')
    header=bytes([0x70+len(pd)]) if len(pd)<=32 else (b'\x91'+bytes([len(pd)]) if len(pd)<=255 else b'\x92'+len(pd).to_bytes(2,'little'))
    if auth_type not in (None,8):raise ValueError('Unsupported PairSetup authentication profile')
    body=(b'\xe4' if auth_type is not None else b'\xe3')+b'\x43_pd'+header+pd
    if auth_type is not None:body+=b'\x45_auTy'+opack(auth_type)
    body+=b'\x45_pwTy\x09\x42_x'+bytes([8+x])
    return b'\x04'+len(body).to_bytes(3,'big')+body


class PinInput:
    input_kind='operator_pin'
    def __init__(self,root,session):
        if uuid.UUID(session).hex!=session:raise ValueError('Session token')
        self.root=Path(root);self.session=session
        self.path=self.root/('companion-pairing-'+session+'.pin.dpapi')
        self.status=self.root/('companion-pairing-'+session+'.status.json')
    def update(self,phase):
        value={'session':self.session,'phase':phase,
               'native_session_verified':False,'updated_unix':time.time()}
        temporary=self.status.with_suffix('.tmp');temporary.write_text(json.dumps(value),encoding='utf-8');temporary.replace(self.status)
    def poll(self):
        if not self.path.exists():return None
        raw=self.path.read_bytes()
        if len(raw)>65536:raise ValueError('Input budget')
        try:
            value=json.loads(dpapi(raw,decrypt=True))
            if value.get('session')!=self.session:raise ValueError('Stale PIN session')
            if value.get('cancel') is True:raise ValueError('Operator cancelled')
            pin=value.get('pin')
            if not isinstance(pin,str) or not 4<=len(pin)<=8 or not pin.isascii() or not pin.isdigit():raise ValueError('PIN shape')
            return pin
        finally:self.path.unlink()


class PairingEndpoint(SetupEndpoint):
    stream_frame=VerifyEndpoint.stream_frame
    expected_ack=VerifyEndpoint.expected_ack
    def __init__(self,*,input_channel,store,resume_record=None,self_info_macs=None,auth_type=None,**kwargs):
        super().__init__(auth_type=auth_type,**kwargs)
        if auth_type not in (None,8):raise ValueError('Unsupported PairSetup authentication profile')
        self.pairing_auth_type=8 if auth_type==8 else 0
        if resume_record is not None and resume_record.get('pairing_auth_type',0)!=self.pairing_auth_type:
            raise ValueError('Pending PairSetup authentication profile mismatch')
        self.self_info_macs={'mac':self.mac} if self_info_macs is None else {
            key:parse_mac(value) for key,value in self_info_macs.items()
            if key in ('mac','wifiMAC') and value is not None}
        if 'mac' not in self.self_info_macs:
            raise ValueError('Primary host MAC required')
        self.input=input_channel;self.store=store
        self.build_wire=lambda fields,x:wire(fields,x,auth_type=auth_type)
        self.sent_bytes=0;self.auth_phase='waiting_m2'
        self.srp=None;self.challenge=None;self.window=0;self.last_keepalive=0;self.wait_deadline=None
        self.pin_attempted=False;self.credential_attempted=False
        self.credential_input_kind=getattr(input_channel,'input_kind','unspecified')
        self.completed=False;self.auth_error=None;self.record=None;self.cipher=None
        self.proof_verified=False;self.m5_sent=False;self.challenge_observed=False;self.peer_closed_during_pin_wait=False
        self.peer_error_stage=None;self.peer_envelope_error_code=None;self.peer_pairing_error_present=False
        self.peer_pairing_error_code=None
        self.resume_record=resume_record;self.resumed_pending=resume_record is not None
        self.input.update(self.auth_phase)
    def frame_sent(self,frame):
        if frame[20]==6 and frame[67]==ACK|8:
            header=(frame[66]>>4)*4;self.sent_bytes+=int.from_bytes(frame[18:20],'big')-header
            if self.auth_phase=='waiting_m6':self.m5_sent=True
        if frame[20]==6 and frame[67]==RST|ACK and self.auth_phase=='waiting_pin' and self.tcp_state=='peer_closed_incomplete':
            self.auth_phase='peer_closed_waiting_pin';self.peer_closed_during_pin_wait=True
            self.challenge=None;self.input.update(self.auth_phase)
        super().frame_sent(frame)
    def close_actions(self,phase):
        self.auth_phase=phase;self.tcp_state='response_observed';self.input.update(phase)
        if self.srp:self.srp.discard()
        self.challenge=None;self.cipher=None
        return [self.stream_frame(ACK),self.stream_frame(RST|ACK)]
    def response_actions(self,peer_closed,window):
        try:
            message=decode(bytes(self.buffer)[4:]);fields=unpack_tlv(message['_pd'])
            observation=self.observation or {}
            if observation.get('envelope_error_present'):
                self.peer_error_stage=self.auth_phase
                code=observation.get('envelope_error_code')
                if type(code) is int and -(1 << 63)<=code<(1 << 64):
                    self.peer_envelope_error_code=code
            if 7 in fields:
                self.peer_error_stage=self.auth_phase
                self.peer_pairing_error_present=True
                code=fields[7]
                if len(code)==1:self.peer_pairing_error_code=code[0]
            if self.observation.get('envelope_error_present') or 7 in fields or peer_closed:raise ValueError('Setup rejected')
            self.window=window
            if self.auth_phase=='waiting_m2':
                if not self.observation.get('setup_challenge_observed'):raise ValueError('Not setup challenge')
                self.challenge_observed=True;self.challenge=(fields[2],fields[3]);self.auth_phase='waiting_pin'
                self.wait_deadline=time.monotonic()+240;self.last_keepalive=time.monotonic()
                self.input.update('waiting_pin');self.buffer.clear();self.observation=None
                return [self.stream_frame(ACK)]
            if self.auth_phase=='waiting_m4':
                if fields.get(6)!=b'\x04':raise ValueError('Expected server proof')
                self.srp.verify(fields.get(4));self.proof_verified=True
                secret=unhexlify(self.srp.session.key)
                if self.resume_record is None:
                    signer=Ed25519PrivateKey.generate();identity=str(uuid.uuid4())
                    public=signer.public_key().public_bytes_raw()
                    self.record={'protocol':'companion','pairing_auth_type':self.pairing_auth_type,
                        'peer_identity_category':13 if self.pairing_auth_type==8 else None,
                        'host_identifier':identity,
                        'host_private_key':base64.b64encode(signer.private_bytes_raw()).decode(),
                        'host_public_key':base64.b64encode(public).decode()}
                    self.store.save(self.record,'pending')
                else:
                    identity=self.resume_record.get('host_identifier')
                    private=base64.b64decode(self.resume_record.get('host_private_key',''),validate=True)
                    public=base64.b64decode(self.resume_record.get('host_public_key',''),validate=True)
                    if not isinstance(identity,str) or not 1<=len(identity.encode())<=256:
                        raise ValueError('Pending host identity')
                    signer=Ed25519PrivateKey.from_private_bytes(private)
                    if signer.public_key().public_bytes_raw()!=public:
                        raise ValueError('Pending host key mismatch')
                    self.record={'protocol':'companion','host_identifier':identity,
                        'pairing_auth_type':self.pairing_auth_type,
                        'peer_identity_category':13 if self.pairing_auth_type==8 else None,
                        'host_private_key':self.resume_record['host_private_key'],
                        'host_public_key':self.resume_record['host_public_key']}
                signature=signer.sign(derive(secret,'Pair-Setup-Controller-Sign-Salt','Pair-Setup-Controller-Sign-Info')+identity.encode()+public)
                # SetupClientExchange sends PairingSessionGetSelfInfo as the
                # outer M5 peer-info TLV (0x11). Its native builder includes
                # the UserAssignedDeviceName answer under "name". Keep this
                # distinct from the encrypted Info TLV (0x17), even though
                # both currently carry the same Windows host name and MACs.
                self_info={'name':platform.node(),**self.self_info_macs}
                info=dict(self_info)
                plain=pack_tlv({1:identity.encode(),3:public,10:signature,17:opack(info)})
                self.cipher=ChaCha20Poly1305(derive(secret,'Pair-Setup-Encrypt-Salt','Pair-Setup-Encrypt-Info'))
                encrypted=self.cipher.encrypt(b'\0'*4+b'PS-Msg05',plain,None)
                # iPadOS SetupServerExchange decodes the peer self-info from
                # the outer M5 TLV 0x11 before decrypting TLV 0x05. Keep this
                # measured NCM MAC separate from the encrypted Info (0x17).
                request=self.build_wire({6:b'\x05',5:encrypted,11:opack(self_info)},3)
                if window<len(request):raise ValueError('Insufficient receive window')
                self.auth_phase='waiting_m6';self.input.update(self.auth_phase);self.buffer.clear();self.observation=None
                return [self.stream_frame(ACK),self.stream_frame(ACK|8,request)]
            if self.auth_phase!='waiting_m6' or fields.get(6)!=b'\x06':raise ValueError('Unexpected setup response')
            secret=unhexlify(self.srp.session.key)
            plain=self.cipher.decrypt(b'\0'*4+b'PS-Msg06',fields[5],None)
            report,peer=peer_proof(plain,secret)
            if not report.get('peer_signature_verified'):raise ValueError('Verified accessory signature required')
            self.record.update({'m6_aead_verified':True,'peer_proof_tlv':base64.b64encode(plain).decode(),**report})
            self.store.save(self.record,'result');self.completed=True
            return self.close_actions('enrolled')
        except Exception as error:
            self.auth_error='PeerErrorResponse' if self.peer_error_stage is not None else type(error).__name__
            return self.close_actions('rejected')
    def tick(self,now):
        frames=super().tick(now)
        if self.auth_phase!='waiting_pin' or self.done:return frames
        try:
            if now>=self.wait_deadline:return frames+self.close_actions('pin_wait_expired')
            pin=self.input.poll()
            if pin is not None:
                self.srp=SrpProof(password=pin);pin=None
                fields=self.srp.start(*self.challenge);self.challenge=None
                request=self.build_wire(fields,2)
                if self.window<len(request):raise ValueError('Insufficient receive window')
                self.credential_attempted=True
                self.pin_attempted=(self.credential_input_kind=='operator_pin')
                self.auth_phase='waiting_m4';self.input.update(self.auth_phase)
                return frames+[self.stream_frame(ACK|8,request)]
            if now-self.last_keepalive>=8:
                # Standard TCP keepalive: no application payload, no PairSetup retry.
                self.last_keepalive=now
                return frames+[tcp_frame(self.mac,self.peer_mac,self.address,self.peer,self.source_port,self.port,
                    (self.expected_ack()-1)&MASK,self.rx_next,ACK)]
        except Exception as error:
            self.auth_error=type(error).__name__;return frames+self.close_actions('rejected')
        return frames
    def fail(self):
        super().fail()
        if getattr(self,'srp',None):self.srp.discard()
        if hasattr(self,'input'):self.input.update('transport_failed')
    def summary(self,now,*,include_addresses=False):
        report=super().summary(now,include_addresses=include_addresses)
        report['companion_coordinated_setup']={'phase':self.auth_phase,'pin_attempted':self.pin_attempted,
          'credential_attempted':self.credential_attempted,'credential_input_kind':self.credential_input_kind,
          'challenge_observed':self.challenge_observed,'peer_closed_during_pin_wait':self.peer_closed_during_pin_wait,
          'srp_server_proof_verified':self.proof_verified,
          'm5_usb_out_write_completed':self.m5_sent,'m5_tcp_acknowledged':self.m5_peer_acknowledged,
          'credentials_enrolled':self.completed,'error_type':self.auth_error,'native_session_verified':False,
          'peer_error_stage':self.peer_error_stage,'peer_envelope_error_code':self.peer_envelope_error_code,
          'peer_pairing_error_present':self.peer_pairing_error_present,
          'peer_pairing_error_code':self.peer_pairing_error_code}
        report['companion_coordinated_setup']['resumed_pending_identity']=self.resumed_pending
        if not self.completed:
            if self.srp:self.srp.discard()
            self.input.update('closed_without_enrollment')
        self.record=None;self.challenge=None;self.cipher=None
        return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prepare',action='store_true',required=True)
    p.add_argument('--peer',required=True);p.add_argument('--port',required=True,type=int);p.add_argument('--session',required=True)
    p.add_argument('--auth-type',type=int,choices=(8,))
    args=p.parse_args();repo=Path(__file__).resolve().parents[2]
    try:
        target=json.loads((repo/'artifacts/usb-debug/credential-target.json').read_text(encoding='utf-8-sig'))
        snapshot=json.loads((repo/'artifacts/usb-debug/diagnostic-binding.json').read_text(encoding='utf-8-sig'))
        if hashlib.sha256(snapshot['InstanceId'].encode()).hexdigest()!=target['instance_hash']:raise ValueError('USB target mismatch')
        from credential_provider import companion_credential_root
        root=companion_credential_root(repo/'artifacts/native-credentials',target['usb_binding'])
        companion_root=root/'companion'
        if any(companion_root.glob('*.dpapi')):
            store,resume_record=CredentialStore.resume_pending(companion_root,target['usb_binding'])
        else:
            store=CredentialStore(companion_root,target['usb_binding']);resume_record=None
        endpoint=PairingEndpoint(input_channel=PinInput(repo/'artifacts/usb-debug',args.session),store=store,
            resume_record=resume_record,
            self_info_macs=read_windows_pairing_macs(),auth_type=args.auth_type,peer=args.peer,port=args.port)
        with UsbSession() as session:report=run(session,endpoint,seconds=300,interactive_wait=True,stop_when=lambda ep:ep.done)
    except Exception as error:report={'error_type':type(error).__name__,'native_session_verified':False}
    print(json.dumps(report,indent=2))
    return 0 if report.get('ipv6',{}).get('companion_coordinated_setup',{}).get('credentials_enrolled') and report.get('cleanup')=='deconfigured' and not any(k in report for k in ('error_type','receive_error_type','cleanup_error_type')) else 1


if __name__=='__main__':raise SystemExit(main())
