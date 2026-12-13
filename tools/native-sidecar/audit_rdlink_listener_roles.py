"""Reproduce the XPC-versus-TCP role correction on hash-pinned 23H128 rapportd."""
import argparse
import json
from inspect_receiver_selectors import metadata, scan


def audit(path):
    classes = metadata(path, 'RPRemoteDisplayDaemon')['classes']
    methods = {m['selector']: m['implementation'] for c in classes
               if c['class'] == 'RPRemoteDisplayDaemon' for m in c['methods']}
    expected = {'listener:shouldAcceptNewConnection:': '0x1000c0bb0',
                '_serverTCPHandleConnectionStarted:': '0x1000bb588',
                '_connectionConfigureCommon:': '0x1000b4a98'}
    if any(methods.get(k) != v for k, v in expected.items()):
        raise ValueError('Method ownership/address mismatch')
    selectors = ['initWithDaemon:xpcCnx:', 'setExportedInterface:',
                 'setExportedObject:', 'setRemoteObjectInterface:',
                 'setTcpConnection:', '_connectionConfigureCommon:',
                 'setSessionStartHandler:', 'setAuthCompletionHandler:']
    calls = scan(path, selectors)['calls']
    required = {'0x1000c0bf4': 'initWithDaemon:xpcCnx:',
                '0x1000c0c78': 'setExportedInterface:',
                '0x1000c0c88': 'setExportedObject:',
                '0x1000c0d0c': 'setRemoteObjectInterface:',
                '0x1000bb694': 'setTcpConnection:',
                '0x1000bb6a4': '_connectionConfigureCommon:',
                '0x1000bb7e4': 'setSessionStartHandler:',
                '0x1000b4cec': 'setAuthCompletionHandler:'}
    observed = {row[1]: row[0] for row in calls}
    if any(observed.get(address) != name for address, name in required.items()):
        raise ValueError('Selector call mismatch')
    return {'status': 'verified', 'checked_calls': len(required),
            'listener_delegate_role': 'local_xpc',
            'tcp_setup_method': methods['_serverTCPHandleConnectionStarted:'],
            'tcp_accept_policy_proven': False, 'pair_verify_failure_proven': False,
            'sidecar_admission_proven': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    args = parser.parse_args()
    print(json.dumps(audit(args.image)))
