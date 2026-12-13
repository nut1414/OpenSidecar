"""Probe one RemotePairing lockdown service using existing Apple USB trust.

No Pair/Unpair, credential registration or developer-mode change. Optional handshake/setup M1.
Pair record/certificates remain in memory. Output is fixed redacted metadata.
"""
import argparse
import json
import plistlib
import select
import socket
import struct
import sys
import time
from pathlib import Path
from usbmux_probe import HOST, PORT, mux_request, recv_exact, base

SERVICE = 'com.apple.dt.remotepairingdeviced.lockdown'
ERRORS = {'InvalidHostID', 'InvalidPairRecord', 'MissingPairRecord',
          'SessionInactive', 'PasswordProtected', 'InvalidService',
          'ServiceProhibited', 'DeviceLocked', 'UserDeniedPairing', 'MissingValue'}


def exchange(sock, request, **fields):
    body = plistlib.dumps({'Label': 'opensidecar-rp-service-probe', 'Request': request, **fields})
    sock.sendall(struct.pack('>I', len(body)) + body)
    size = struct.unpack('>I', recv_exact(sock, 4))[0]
    if not 0 < size <= 1024 * 1024:
        raise ValueError('Reply size')
    response = plistlib.loads(recv_exact(sock, size))
    if not isinstance(response, dict) or response.get('Request') != request:
        raise ValueError('Reply request mismatch')
    return response


def error_code(reply):
    code = reply.get('Error')
    return code if isinstance(code, str) and code in ERRORS else 'other_error'


class MemoryTls:
    def __init__(self, sock, record):
        from OpenSSL import SSL, crypto
        self.ssl = SSL
        self.socket = sock
        context = SSL.Context(SSL.TLS_CLIENT_METHOD)
        context.set_min_proto_version(SSL.TLS1_2_VERSION)
        context.use_certificate(crypto.load_certificate(crypto.FILETYPE_PEM, record['HostCertificate']))
        context.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, record['HostPrivateKey']))
        context.check_privatekey()
        pinned = crypto.dump_certificate(crypto.FILETYPE_ASN1,
                    crypto.load_certificate(crypto.FILETYPE_PEM, record['DeviceCertificate']))
        # Trust this exact device certificate from the pre-existing USB pairing,
        # not arbitrary network certificates. Intermediates cannot replace the leaf.
        context.set_verify(SSL.VERIFY_PEER, lambda conn, cert, errno, depth, ok:
                           depth > 0 or crypto.dump_certificate(crypto.FILETYPE_ASN1, cert) == pinned)
        self.conn = SSL.Connection(context, sock)
        self.conn.set_connect_state()
        sock.setblocking(False)
        self._call(self.conn.do_handshake)
        if crypto.dump_certificate(crypto.FILETYPE_ASN1, self.conn.get_peer_certificate()) != pinned:
            raise ValueError('Device certificate mismatch')

    def _call(self, function, *args):
        deadline = time.monotonic() + 5
        while True:
            try:
                return function(*args)
            except (self.ssl.WantReadError, self.ssl.WantWriteError) as error:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('TLS timeout') from None
                read = isinstance(error, self.ssl.WantReadError)
                r, w, _ = select.select([self.socket] if read else [],
                                        [] if read else [self.socket], [], remaining)
                if not r and not w:
                    raise TimeoutError('TLS timeout')

    def sendall(self, data):
        while data:
            count = self._call(self.conn.send, data)
            if count <= 0:
                raise ConnectionError('TLS closed')
            data = data[count:]

    def recv(self, size):
        try:
            return self._call(self.conn.recv, size)
        except self.ssl.ZeroReturnError:
            return b''


def probe(connect=socket.create_connection, tls_factory=MemoryTls, *, handshake=False, setup_start=False, setup_proof=False, enroll=False, verify=False, per_device_credentials=False):
    report = {'service': SERVICE, 'existing_usb_trust_verified': False,
              'session_tls_verified': False, 'service_available': False,
              'session_stopped': False, 'enrollment_attempted': False,
              'native_session_verified': False}
    if verify and (enroll or setup_start or setup_proof):raise ValueError('Verify cannot enroll')
    setup_proof = setup_proof or enroll
    setup_start = setup_start or setup_proof
    session_id = None
    channel = None
    try:
        with connect((HOST, PORT), 5) as mux:
            devices = mux_request(mux, 1, base('ListDevices')).get('DeviceList')
        if not isinstance(devices, list) or len(devices) > 64:
            raise ValueError('Device list')
        targets = [d for d in devices if isinstance(d, dict) and isinstance(d.get('Properties'), dict)
                   and d['Properties'].get('ConnectionType') == 'USB'
                   and d['Properties'].get('ProductID') == 0x12ab]
        if len(targets) != 1:
            raise ValueError('Ambiguous USB target')
        target = targets[0]
        serial = target['Properties'].get('SerialNumber')
        device_id = target.get('DeviceID')
        if not isinstance(serial, str) or not 1 <= len(serial) <= 256 or type(device_id) is not int or device_id <= 0:
            raise ValueError('Target metadata')
        import hashlib
        from credential_store import device_directory
        binding = hashlib.sha256(serial.encode()).hexdigest()
        credential_root = Path(__file__).resolve().parents[2]/'artifacts/native-credentials'
        if per_device_credentials:
            credential_root = device_directory(credential_root, binding)
        with connect((HOST, PORT), 5) as mux:
            saved = mux_request(mux, 2, {**base('ReadPairRecord'), 'PairRecordID': serial}).get('PairRecordData')
        if not isinstance(saved, bytes) or len(saved) > 1024 * 1024:
            raise ValueError('Existing pair record required')
        record = plistlib.loads(saved)
        if not isinstance(record, dict):
            raise ValueError('Pair record type')
        for field in ('HostID', 'SystemBUID'):
            if not isinstance(record.get(field), str) or not 1 <= len(record[field]) <= 256:
                raise ValueError('Missing existing host identity')
        for field in ('HostCertificate', 'HostPrivateKey', 'DeviceCertificate'):
            if not isinstance(record.get(field), bytes) or not 1 <= len(record[field]) <= 65536:
                raise ValueError('Missing certificate')
        with connect((HOST, PORT), 5) as sock:
            reply = mux_request(sock, 3, {**base('Connect'), 'DeviceID': device_id, 'PortNumber': socket.htons(62078)})
            if reply.get('Number') != 0:
                raise ConnectionError('USB connect rejected')
            channel = sock
            try:
                start = exchange(channel, 'StartSession', HostID=record['HostID'], SystemBUID=record['SystemBUID'])
                if 'Error' in start:
                    report['session_error'] = error_code(start)
                    return report
                session_id = start.get('SessionID')
                if not isinstance(session_id, str) or not 1 <= len(session_id) <= 256:
                    raise ValueError('Session identifier')
                report['existing_usb_trust_verified'] = True
                if start.get('EnableSessionSSL') is not True:
                    report['session_error'] = 'tls_required_by_probe'
                    return report
                # A failed TLS transition makes the original plain channel unusable.
                channel = None
                channel = tls_factory(sock, record)
                report['session_tls_verified'] = True
                response = exchange(channel, 'StartService', Service=SERVICE)
                if 'Error' in response:
                    report['service_error'] = error_code(response)
                elif type(response.get('Port')) is int and 1 <= response['Port'] <= 65535:
                    report['service_available'] = True
                    report['service_ssl_required'] = response.get('EnableServiceSSL') is True
                    if handshake or setup_start or verify:
                        if not report['service_ssl_required']:
                            raise ValueError('Service TLS required by probe')
                        from rp_handshake_probe import observe
                        with connect((HOST, PORT), 5) as service_sock:
                            connected = mux_request(service_sock, 4, {**base('Connect'),
                                'DeviceID': device_id, 'PortNumber': socket.htons(response['Port'])})
                            if connected.get('Number') != 0:
                                raise ConnectionError('Service connect rejected')
                            service_channel = tls_factory(service_sock, record)
                            report['service_tls_verified'] = True
                            report['handshake'] = observe(service_channel)
                            if verify:
                                import hashlib
                                from credential_provider import load
                                from rp_verify_probe import perform
                                client=load(credential_root,binding)
                                report['pair_verify']=perform(service_channel,client)
                            if setup_start:
                                from rp_setup_start_probe import observe as setup_observe
                                report['enrollment_attempted'] = True
                                if enroll:
                                    import hashlib
                                    from credential_store import CredentialStore
                                    store = CredentialStore(credential_root,binding)
                                    report['setup_start'] = setup_observe(service_channel,proof=True,store=store)
                                else:
                                    report['setup_start'] = setup_observe(service_channel, proof=True) if setup_proof else setup_observe(service_channel)
                else:
                    raise ValueError('Service metadata')
            finally:
                if session_id is not None and channel is not None:
                    try:
                        stop = exchange(channel, 'StopSession', SessionID=session_id)
                        report['session_stopped'] = 'Error' not in stop
                    except Exception as error:
                        report['stop_error_type'] = type(error).__name__
    except Exception as error:
        report['error_type'] = type(error).__name__
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tls-dependencies', type=Path, required=True)
    parser.add_argument('--handshake', action='store_true', help='Observe one handshake; no pairing fallback')
    parser.add_argument('--setup-start', action='store_true', help='One setup M1 after handshake; no SRP/M5 or saved credentials')
    parser.add_argument('--setup-proof', action='store_true', help='Verify trusted-USB SRP server proof; no M5 registration')
    parser.add_argument('--enroll', action='store_true', help='Register a genuine local signer; protected user-bound storage; no remote unlock')
    parser.add_argument('--verify', action='store_true', help='Reuse verified protected credentials; no enrollment fallback')
    parser.add_argument('--per-device-credentials', action='store_true',
                        help='Use an isolated measured-device directory; no legacy credential fallback')
    args = parser.parse_args()
    sys.path.insert(0, str(args.tls_dependencies.resolve(strict=True)))
    result = probe(handshake=args.handshake, setup_start=args.setup_start, setup_proof=args.setup_proof,enroll=args.enroll,verify=args.verify,per_device_credentials=args.per_device_credentials)
    print(json.dumps(result, indent=2))
    observed = not (args.handshake or args.setup_start or args.setup_proof or args.enroll or args.verify) or result.get('handshake', {}).get('handshake_observed')
    started = not (args.setup_start or args.setup_proof or args.enroll) or result.get('setup_start', {}).get('setup_challenge_observed')
    verified = not (args.setup_proof or args.enroll) or result.get('setup_start', {}).get('srp_server_proof_verified')
    registered = not args.enroll or result.get('setup_start', {}).get('credentials_enrolled')
    reused = not args.verify or result.get('pair_verify', {}).get('pair_verify_completed')
    return 0 if observed and started and verified and registered and reused and result['service_available'] and result['session_tls_verified'] and result['session_stopped'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
