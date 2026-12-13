import json
import plistlib
import unittest
from unittest.mock import patch
import rp_service_probe as p


class Socket:
    def __enter__(self): return self
    def __exit__(self, *args): pass


class ServiceProbeTests(unittest.TestCase):
    def run_probe(self, *, error=None, tls_fail=False, missing=False, malformed=False, handshake=False, observation_fail=False, setup_start=False):
        calls=[]
        secret='private-host-identifier'
        record={'HostID':secret,'SystemBUID':'private-buid','HostCertificate':b'host-cert',
                'HostPrivateKey':b'private-key','DeviceCertificate':b'device-cert'}
        def mux(sock, tag, data):
            calls.append(data['MessageType'])
            if data['MessageType']=='ListDevices':
                return {'DeviceList':[{'DeviceID':3,'Properties':{'ConnectionType':'USB','ProductID':0x12ab,'SerialNumber':'private-serial'}}]}
            if data['MessageType']=='ReadPairRecord':
                return {} if missing else {'PairRecordData':plistlib.dumps(record)}
            if data['MessageType']=='Connect': return {'Number':0}
            raise AssertionError('Forbidden USB message')
        def exchange(sock, request, **fields):
            calls.append(request)
            if request=='StartSession':return {'SessionID':'private-session','EnableSessionSSL':True}
            if request=='StartService':
                self.assertEqual(fields, {'Service':p.SERVICE})
                if error:return {'Error':error}
                if malformed:return {'Port':True}
                return {'Port':50000,'EnableServiceSSL':True}
            if request=='StopSession':return {}
            raise AssertionError('Forbidden lockdown request')
        def tls(sock, saved):
            self.assertEqual(saved,record)
            if tls_fail:raise ValueError('secret TLS detail')
            return sock
        def observe(channel):
            calls.append('Handshake')
            if observation_fail:raise ValueError('private-device-content')
            return {'handshake_observed':True,'native_session_verified':False}
        def setup_observe(channel):
            calls.append('SetupStart')
            return {'setup_challenge_observed':True,'credentials_enrolled':False}
        with patch.object(p,'mux_request',mux),patch.object(p,'exchange',exchange),patch('rp_handshake_probe.observe',observe),patch('rp_setup_start_probe.observe',setup_observe):
            result=p.probe(connect=lambda *args:Socket(),tls_factory=tls,handshake=handshake,setup_start=setup_start)
        text=json.dumps(result)
        for value in ['private-host','private-key','private-buid','private-serial','private-session','secret TLS detail']:
            self.assertNotIn(value,text)
        self.assertFalse(result['native_session_verified']);self.assertEqual(result['enrollment_attempted'],setup_start and not observation_fail)
        return result,calls

    def test_existing_trust_service_and_stop(self):
        r,c=self.run_probe()
        self.assertTrue(r['service_available']);self.assertTrue(r['session_stopped'])
        self.assertEqual(c,['ListDevices','ReadPairRecord','Connect','StartSession','StartService','StopSession'])

    def test_service_refusal_still_stops(self):
        r,c=self.run_probe(error='InvalidService')
        self.assertFalse(r['service_available']);self.assertTrue(r['session_stopped'])
        self.assertEqual(r['service_error'],'InvalidService')

    def test_unknown_error_is_redacted(self):
        r,c=self.run_probe(error='private-host-identifier')
        self.assertEqual(r['service_error'],'other_error')

    def test_tls_failure_cannot_start_service_or_send_plain_stop(self):
        r,c=self.run_probe(tls_fail=True)
        self.assertNotIn('StartService',c);self.assertNotIn('StopSession',c)
        self.assertFalse(r['session_tls_verified']);self.assertFalse(r['session_stopped'])

    def test_missing_record_never_autopairs(self):
        r,c=self.run_probe(missing=True)
        self.assertEqual(c,['ListDevices','ReadPairRecord'])

    def test_setup_start_is_explicit_and_marks_attempt(self):
        r,c=self.run_probe(setup_start=True)
        self.assertEqual(c[-4:],['Connect','Handshake','SetupStart','StopSession'])
        self.assertTrue(r['setup_start']['setup_challenge_observed'])
        self.assertFalse(r['setup_start']['credentials_enrolled'])
        self.assertTrue(r['session_stopped'])

    def test_failed_handshake_never_starts_setup(self):
        r,c=self.run_probe(setup_start=True,observation_fail=True)
        self.assertNotIn('SetupStart',c)
        self.assertTrue(r['session_stopped'])

    def test_handshake_uses_service_tls_and_closes_lockdown(self):
        r,c=self.run_probe(handshake=True)
        self.assertTrue(r['service_tls_verified']);self.assertTrue(r['session_stopped'])
        self.assertTrue(r['handshake']['handshake_observed'])
        self.assertEqual(c[-3:],['Connect','Handshake','StopSession'])

    def test_handshake_failure_still_closes_lockdown(self):
        r,c=self.run_probe(handshake=True,observation_fail=True)
        self.assertTrue(r['session_stopped']);self.assertNotIn('handshake',r)
        self.assertEqual(c[-1],'StopSession')
        self.assertNotIn('private-device-content',json.dumps(r))

    def test_malformed_port_not_success_and_stops(self):
        r,c=self.run_probe(malformed=True)
        self.assertFalse(r['service_available']);self.assertTrue(r['session_stopped'])


if __name__=='__main__':unittest.main()
