"""One native Rapport public-profile PairSetup over USB with strict peer proof."""
import argparse
import hashlib
import json
from pathlib import Path

from companion_auth import pack_tlv
from companion_pairing_probe import PairingEndpoint
from credential_store import CredentialStore
from native_usb import UsbSession
from ncm_ipv6_probe import run
from windows_pairing_identity import read_windows_pairing_macs

OBSERVATION_SECONDS = 30


def public_wire(fields, transaction):
    pd = pack_tlv(fields)
    if len(pd) > 4092:
        raise ValueError('Setup payload budget')
    header = (bytes([0x70 + len(pd)]) if len(pd) <= 32 else
              b'\x91' + bytes([len(pd)]) if len(pd) <= 255 else
              b'\x92' + len(pd).to_bytes(2, 'little'))
    body = b'\xe2\x43_pd' + header + pd + b'\x42_x' + bytes([8 + transaction])
    return b'\x04' + len(body).to_bytes(3, 'big') + body


def public_setup_frame():
    frame = public_wire({0: b'\x00', 6: b'\x01'}, 1)
    return b'\x03' + frame[1:]


class PublicPasswordInput:
    """Supplies Rapport's firmware-defined public profile exactly once."""
    input_kind = 'public_profile_password'
    def __init__(self):
        self.available = True
        self.phase = 'created'

    def update(self, phase):
        self.phase = phase

    def poll(self):
        if not self.available:
            return None
        self.available = False
        return 'public'


class PublicPairingEndpoint(PairingEndpoint):
    def __init__(self, *, store, **kwargs):
        super().__init__(input_channel=PublicPasswordInput(), store=store, **kwargs)
        self.request = public_setup_frame()
        self.build_wire = public_wire

    def summary(self, now, *, include_addresses=False):
        report = super().summary(now, include_addresses=include_addresses)
        detail = report['companion_coordinated_setup']
        detail['native_public_profile'] = True
        detail['request_has_password_type'] = False
        detail['request_has_auth_type'] = False
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', required=True)
    parser.add_argument('--peer', required=True)
    parser.add_argument('--port', required=True, type=int)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    stage = 'target_validation'
    try:
        target = json.loads((repo / 'artifacts/usb-debug/credential-target.json').read_text(encoding='utf-8-sig'))
        snapshot = json.loads((repo / 'artifacts/usb-debug/diagnostic-binding.json').read_text(encoding='utf-8-sig'))
        if hashlib.sha256(snapshot['InstanceId'].encode()).hexdigest() != target['instance_hash']:
            raise ValueError('USB target mismatch')
        stage = 'credential_store'
        from credential_provider import companion_credential_root
        root = companion_credential_root(repo / 'artifacts/native-credentials', target['usb_binding'])
        companion_root = root / 'companion'
        if any(companion_root.glob('*.dpapi')):
            store, resume_record = CredentialStore.resume_pending(companion_root, target['usb_binding'])
        else:
            store = CredentialStore(companion_root, target['usb_binding'])
            resume_record = None
        stage = 'endpoint_initialization'
        endpoint = PublicPairingEndpoint(store=store, resume_record=resume_record,
                                         self_info_macs=read_windows_pairing_macs(),
                                         peer=args.peer, port=args.port)
        stage = 'usb_open'
        with UsbSession() as session:
            stage = 'protocol_run'
            report = run(session, endpoint, seconds=OBSERVATION_SECONDS, stop_when=lambda ep: ep.done)
    except Exception as error:
        report = {'error_type': type(error).__name__, 'failure_stage': stage,
                  'native_session_verified': False}
    print(json.dumps(report, indent=2))
    setup = report.get('ipv6', {}).get('companion_coordinated_setup', {})
    clean = report.get('cleanup') == 'deconfigured'
    errors = any(key in report for key in ('error_type', 'receive_error_type', 'cleanup_error_type'))
    return 0 if setup.get('credentials_enrolled') and clean and not errors else 1


if __name__ == '__main__':
    raise SystemExit(main())
