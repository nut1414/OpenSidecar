"""One bounded Companion Pair-Setup M1; observe response, never submit a PIN."""
import argparse,json
from companion_m1_probe import M1Endpoint
from companion_auth import pack_tlv,unpack_tlv
from opack_inspect import decode,encode as opack
from native_usb import UsbSession
from ncm_ipv6_probe import run


def setup_frame(password_type=1,auth_type=None):
    # Type 1 preserves the historical default. Type 3 is the exact-build
    # RemoteDisplay server default candidate; 9 is a distinct visual profile.
    # Type 10 is the exact pairingInfo client password type consumed by the
    # native Sidecar activation path (identity type 13).
    # Do not make this probe a general password-type selector.
    if password_type not in (1, 3, 9, 10):
        raise ValueError('Only the measured password-type probes 1, 3, 9 and 10 are supported')
    if auth_type not in (None,8):
        raise ValueError('Unsupported PairSetup authentication profile')
    if password_type == 10 and auth_type != 8:
        raise ValueError('Password type 10 is only supported with the native auth-type-8 profile')
    tlv=pack_tlv({0:b'\x00',6:b'\x01'})
    body=(b'\xe4' if auth_type is not None else b'\xe3')+b'\x43_pd'+bytes([0x70+len(tlv)])+tlv
    if auth_type is not None:body+=b'\x45_auTy'+opack(auth_type)
    body+=b'\x45_pwTy'+opack(password_type)+b'\x42_x\x09'
    return b'\x03'+len(body).to_bytes(3,'big')+body


def setup_metadata(data):
    if len(data)<4:return None
    size=int.from_bytes(data[1:4],'big')
    if data[0]!=4 or not 1<=size<=4092:raise ValueError('Unexpected setup response')
    if len(data)<size+4:return None
    if len(data)!=size+4:raise ValueError('Extra setup response')
    message=decode(data[4:])
    if not isinstance(message,dict):raise ValueError('Setup dictionary required')
    report={'setup_response_observed':True,'credentials_enrolled':False,'native_session_verified':False,
            'envelope_error_present':'_em' in message or message.get('_ec') not in (None,0)}
    if type(message.get('_ec')) is int and -(1 << 63)<=message['_ec']<(1 << 64):report['envelope_error_code']=message['_ec']
    if '_pd' in message:
        fields=unpack_tlv(message['_pd'])
        report['pairing_state']=fields[6][0] if len(fields.get(6,b''))==1 else None
        report['pairing_error_present']=7 in fields
        if len(fields.get(7,b''))==1:report['pairing_error_code']=fields[7][0]
        retry_delay=fields.get(8)
        report['retry_delay_present']=retry_delay is not None
        if retry_delay is not None:
            report['retry_delay_length']=len(retry_delay)
            if 0 < len(retry_delay) <= 4:
                report['retry_delay_seconds']=int.from_bytes(retry_delay,'little')
        report['salt_length']=len(fields.get(2,b''));report['srp_public_length']=len(fields.get(3,b''))
        report['setup_challenge_observed']=fields.get(6)==b'\x02' and 7 not in fields and len(fields.get(2,b''))==16 and len(fields.get(3,b''))==384 and not report['envelope_error_present']
    return report


class SetupEndpoint(M1Endpoint):
    def __init__(self,password_type=1,auth_type=None,**kwargs):
        super().__init__(**kwargs);self.password_type=password_type;self.auth_type=auth_type
        self.request=setup_frame(password_type,auth_type=auth_type)
    def parse_response(self,data):return setup_metadata(data)
    def summary(self,now,*,include_addresses=False):
        report=super().summary(now,include_addresses=include_addresses);report.pop('pair_verify_m1',None)
        report['companion_setup_start']={'requested_password_type':self.password_type,
            'requested_auth_type':self.auth_type,
            'request_write_completed':self.request_sent,'response':self.observation,
            'pairsetup_m1_attempted':self.request_sent,'enrollment_attempted':False,
            'credentials_enrolled':False,'pin_attempted':False,
            'native_session_verified':False}
        return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prepare',action='store_true',required=True)
    p.add_argument('--setup-start',action='store_true',required=True);p.add_argument('--peer',required=True);p.add_argument('--port',type=int,required=True)
    p.add_argument('--password-type',type=int,choices=(1,3,9,10),default=1)
    p.add_argument('--auth-type',type=int,choices=(8,))
    args=p.parse_args()
    try:
        endpoint=SetupEndpoint(password_type=args.password_type,auth_type=args.auth_type,peer=args.peer,port=args.port)
        with UsbSession() as session:report=run(session,endpoint,seconds=12,stop_when=lambda ep:ep.done)
    except Exception as error:report={'error_type':type(error).__name__,'native_session_verified':False}
    print(json.dumps(report,indent=2))
    observed=report.get('ipv6',{}).get('companion_setup_start',{}).get('response')
    return 0 if observed is not None and report.get('ipv6',{}).get('tcp',{}).get('reset_write_completed') and report.get('cleanup')=='deconfigured' and not any(k in report for k in ('error_type','receive_error_type','cleanup_error_type')) else 1


if __name__=='__main__':raise SystemExit(main())
