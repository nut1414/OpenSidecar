"""Supply one live Companion PIN via stdin, never argv or plaintext files."""
import argparse,json,sys,time,uuid
from pathlib import Path
from credential_store import dpapi


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--session',required=True)
    args=p.parse_args()
    try:
        if uuid.UUID(args.session).hex!=args.session:raise ValueError('Session token')
        root=Path(__file__).resolve().parents[2]/'artifacts/usb-debug'
        status=root/('companion-pairing-'+args.session+'.status.json')
        observed=json.loads(status.read_text())
        if observed.get('session')!=args.session or observed.get('phase')!='waiting_pin' or not 0<=time.time()-observed['updated_unix']<=240:
            raise ValueError('No live PIN challenge')
        value=json.loads(sys.stdin.read(2048))
        if value.get('session')!=args.session:raise ValueError('Input session mismatch')
        pin=value.get('pin')
        if value.get('cancel') is not True and (not isinstance(pin,str) or not 4<=len(pin)<=8 or not pin.isascii() or not pin.isdigit()):
            raise ValueError('PIN shape')
        encrypted=dpapi(json.dumps(value,separators=(',',':')).encode())
        destination=root/('companion-pairing-'+args.session+'.pin.dpapi')
        temporary=root/('companion-pairing-'+args.session+'.'+uuid.uuid4().hex+'.input.tmp')
        if destination.exists():raise ValueError('Input already submitted')
        with temporary.open('xb') as file:file.write(encrypted)
        try:temporary.rename(destination)
        finally:
            if temporary.exists():temporary.unlink()
        print(json.dumps({'protected_input_submitted':True,'native_session_verified':False}))
        return 0
    except Exception as error:
        print(json.dumps({'protected_input_submitted':False,'error_type':type(error).__name__}))
        return 1

if __name__=='__main__':raise SystemExit(main())
