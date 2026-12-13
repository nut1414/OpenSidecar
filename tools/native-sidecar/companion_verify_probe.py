"""Strict Companion M1-M4 over measured USB NCM4 using enrolled Windows identity."""
import argparse,hashlib,json
from pathlib import Path
from companion_m1_probe import M1Endpoint
from ncm_tcp_probe import tcp_frame,ACK,RST,MASK
from opack_inspect import decode, encode as opack
from credential_provider import load_for_companion
from native_usb import UsbSession
from companion_auth import PairVerifyClient
from ncm_ipv6_probe import run


class VerifyEndpoint(M1Endpoint):
    def __init__(self,*,verifier,**kwargs):
        if not isinstance(verifier,PairVerifyClient) or verifier.auth_type!=8:
            raise ValueError('Enrolled SessionPaired Companion verifier required')
        super().__init__(**kwargs)
        self.verifier=verifier;self.sent_bytes=0;self.auth_phase='waiting_m2'
        message=verifier.start()
        # Carry the auth profile selected from the verified PairSetup record.
        pd=message['_pd'];body=b'\xe3\x43_pd\x91'+bytes([len(pd)])+pd+b'\x45_auTy'+opack(message['_auTy'])+b'\x42_x\x09'
        self.request=b'\x05'+len(body).to_bytes(3,'big')+body
        self.peer_verified=False;self.m3_sent=False;self.completed=False;self.auth_error=None

    def stream_frame(self,flags,payload=b''):
        return tcp_frame(self.mac,self.peer_mac,self.address,self.peer,self.source_port,self.port,
                         (self.iss+1+self.sent_bytes)&MASK,self.rx_next,flags,payload=payload)

    def expected_ack(self):return (self.iss+1+self.sent_bytes)&MASK

    def frame_sent(self,frame):
        if frame[20]==6 and frame[67]==ACK|8:
            header=(frame[66]>>4)*4
            self.sent_bytes+=int.from_bytes(frame[18:20],'big')-header
            if self.request_sent:self.m3_sent=True
        super().frame_sent(frame)

    def response_actions(self,peer_closed,window):
        try:
            message=decode(bytes(self.buffer)[4:])
            if self.auth_phase=='waiting_m2':
                m3=self.verifier.receive_m2(message);self.peer_verified=True
                pd=m3['_pd'];body=b'\xe2\x43_pd\x91'+bytes([len(pd)])+pd+b'\x42_x\x0a'
                wire=b'\x06'+len(body).to_bytes(3,'big')+body
                if peer_closed or window<len(wire):raise ValueError('Peer cannot receive M3')
                self.auth_phase='waiting_m4';self.buffer.clear();self.observation=None
                return [self.stream_frame(ACK),self.stream_frame(ACK|8,wire)]
            self.verifier.finish(message);self.completed=True;self.auth_phase='verified'
        except Exception as error:
            self.auth_error=type(error).__name__;self.auth_phase='rejected'
            self.verifier._abort()
        self.tcp_state='response_observed'
        return [self.stream_frame(ACK),self.stream_frame(RST|ACK)]

    def fail(self):
        super().fail()
        if hasattr(self,'verifier'):self.verifier._abort()

    def summary(self,now,*,include_addresses=False):
        report=super().summary(now,include_addresses=include_addresses)
        report['companion_pair_verify']={'peer_signature_verified':self.peer_verified,
          'm3_write_completed':self.m3_sent,'pair_verify_completed':self.completed,
          'phase':self.auth_phase,'error_type':self.auth_error,
          'm2_failure_stage':self.verifier.failure_stage,
          'diagnostic_enrolled_peer_key_signature_match':self.verifier.diagnostic_peer_key_match,
          'native_session_verified':False}
        report.pop('pair_verify_m1',None)
        report['tcp']['service_authenticated']=self.completed
        if not self.completed:self.verifier._abort()
        return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prepare',action='store_true',required=True)
    p.add_argument('--peer',required=True);p.add_argument('--port',type=int,required=True)
    args=p.parse_args();repo=Path(__file__).resolve().parents[2]
    try:
        target=json.loads((repo/'artifacts/usb-debug/credential-target.json').read_text(encoding='utf-8-sig'))
        snapshot=json.loads((repo/'artifacts/usb-debug/diagnostic-binding.json').read_text(encoding='utf-8-sig'))
        if hashlib.sha256(snapshot['InstanceId'].encode()).hexdigest()!=target['instance_hash']:
            raise ValueError('Credential target mismatch')
        client,context=load_for_companion(repo/'artifacts/native-credentials',target['usb_binding'])
        endpoint=VerifyEndpoint(verifier=client,peer=args.peer,port=args.port)
        with UsbSession() as session:report=run(session,endpoint,seconds=12,stop_when=lambda ep:ep.done)
        report['credential_context']=context
    except Exception as error:report={'error_type':type(error).__name__,'native_session_verified':False}
    print(json.dumps(report,indent=2))
    passed=report.get('ipv6',{}).get('companion_pair_verify',{}).get('pair_verify_completed')
    reset=report.get('ipv6',{}).get('tcp',{}).get('reset_write_completed')
    return 0 if passed and reset and report.get('cleanup')=='deconfigured' and not any(k in report for k in ('error_type','receive_error_type','cleanup_error_type')) else 1


if __name__=='__main__':raise SystemExit(main())
