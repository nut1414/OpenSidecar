"""Inspect OPACK safely, validate a selected host identity, or merge into NEW DPAPI import."""
import argparse
import base64
import json
import os
from pathlib import Path
import plistlib
import stat
import sys
from uuid import UUID

from opack_inspect import decode

LIMIT = 1024 * 1024


def read_private(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LIMIT:
            raise ValueError('invalid_input')
        if os.name == 'posix' and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise ValueError('input_not_private')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError('input_too_large')
        return data
    finally:
        os.close(fd)


def unpack_record(data):
    root = plistlib.loads(data)
    if not isinstance(root, dict):
        raise ValueError('invalid_record')
    record = root.get('record') if root.get('format') == 'opensidecar-selected-keychain-record-v1' else root
    if not isinstance(record, dict) or record.get('agrp') != 'com.apple.pairing':
        raise ValueError('wrong_record_group')
    identifier, blob = record.get('acct'), record.get('v_Data')
    if not isinstance(identifier, str) or len(identifier) != 36 or str(UUID(identifier)) != identifier.lower():
        raise ValueError('invalid_identifier')
    if not isinstance(blob, bytes) or not 0 < len(blob) <= 65536:
        raise ValueError('invalid_blob')
    decoded = decode(blob)  # Rejects duplicate keys, trailing bytes and excessive nesting.
    if not isinstance(decoded, dict) or not 1 <= len(decoded) <= 32:
        raise ValueError('expected_small_opack_dictionary')
    return identifier, decoded


def inspection(decoded):
    # Slot numbers refer to decoded insertion order. Unknown keys are not printed.
    known = {'pk', 'sk', 'publicKey', 'secretKey', 'edPKData', 'edSKData', 'seed', 'version'}
    return [{'slot': i, 'field': key if isinstance(key, str) and key in known else 'unlisted',
             'kind': type(value).__name__,
             'length': len(value) if isinstance(value, (str, bytes, list, dict)) else None}
            for i, (key, value) in enumerate(decoded.items())]


def validate_pair(private, public, encoding, private_format):
    if encoding not in ('bytes', 'hex') or private_format not in ('seed', 'seed-public'):
        raise ValueError('unsupported_encoding_or_format')
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if encoding == 'hex':
        if not isinstance(private, str) or not isinstance(public, str):
            raise ValueError('expected_hex_strings')
        if any(c not in '0123456789abcdefABCDEF' for c in private + public):
            raise ValueError('invalid_hex')
        private, public = bytes.fromhex(private), bytes.fromhex(public)
    if not isinstance(private, bytes) or not isinstance(public, bytes) or len(public) != 32:
        raise ValueError('invalid_key_fields')
    expected = 32 if private_format == 'seed' else 64
    if len(private) != expected:
        raise ValueError('invalid_private_format')
    seed = private[:32]
    derived = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if derived != public or (private_format == 'seed-public' and private[32:] != public):
        raise ValueError('key_pair_mismatch')
    return seed, public


def host_bundle(identifier, decoded, seed_slot, public_slot, encoding, private_format):
    fields = list(decoded.values())
    if seed_slot == public_slot or not 0 <= seed_slot < len(fields) or not 0 <= public_slot < len(fields):
        raise ValueError('invalid_slots')
    seed, public = validate_pair(fields[seed_slot], fields[public_slot], encoding, private_format)
    return {'format': 'opensidecar-pairing-host-v1', 'host_identifier': identifier,
            'host_private_key': base64.b64encode(seed).decode('ascii'),
            'host_public_key': base64.b64encode(public).decode('ascii')}


def merge_host(base, host):
    if not isinstance(base, dict) or base.get('version') != 1 or base.get('phase') != 'operator_import' or \
            base.get('protocol') != 'companion' or base.get('trust_source') != 'operator_supplied_peer_key':
        raise ValueError('unsupported_base_import')
    if not isinstance(host, dict) or host.get('format') != 'opensidecar-pairing-host-v1':
        raise ValueError('invalid_host_bundle')
    identifier = host['host_identifier']
    if not isinstance(identifier, str) or len(identifier) != 36 or str(UUID(identifier)) != identifier.lower():
        raise ValueError('invalid_identifier')
    seed, public = validate_pair(base64.b64decode(host['host_private_key'], validate=True),
                                base64.b64decode(host['host_public_key'], validate=True), 'bytes', 'seed')
    import re
    if not re.fullmatch('[0-9a-f]{64}', base.get('usb_binding', '')):
        raise ValueError('invalid_usb_binding')
    peer = base.get('peer_identifier')
    if not isinstance(peer, str) or '\0' in peer or not 1 <= len(peer.encode('utf-8')) <= 256 or \
            len(base64.b64decode(base['peer_public_key'], validate=True)) != 32:
        raise ValueError('invalid_peer_pin')
    updated = dict(base)  # Preserve peer, USB binding, and every other existing field.
    updated.update(host_identifier=identifier,
                   host_private_key=base64.b64encode(seed).decode('ascii'),
                   host_public_key=base64.b64encode(public).decode('ascii'))
    return updated


def audit_import(record, base=None):
    required = {'version', 'phase', 'protocol', 'trust_source', 'usb_binding',
                'host_identifier', 'host_private_key', 'host_public_key',
                'peer_identifier', 'peer_public_key'}
    if not isinstance(record, dict) or set(record) != required or type(record['version']) is not int:
        raise ValueError('invalid_native_import_schema')
    host = {'format': 'opensidecar-pairing-host-v1',
            **{key: record[key] for key in ('host_identifier', 'host_private_key', 'host_public_key')}}
    merge_host(record, host)
    preserved = None
    if base is not None:
        expected = merge_host(base, host)
        if expected != record:
            raise ValueError('non_host_fields_changed')
        preserved = True
    return {'status': 'offline_import_validated', 'key_pair_verified': True,
            'base_non_host_fields_preserved': preserved,
            'receiver_acceptance_verified': False, 'usb_binding_live_verified': False}


def write_host(path, data):
    if os.name != 'posix':
        raise ValueError('plaintext_host_export_requires_posix_permissions')
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('private_directory_required')
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    inspect = modes.add_parser('inspect')
    inspect.add_argument('--record', required=True, type=Path)
    export = modes.add_parser('export-host')
    export.add_argument('--record', required=True, type=Path)
    export.add_argument('--seed-slot', required=True, type=int)
    export.add_argument('--public-slot', required=True, type=int)
    export.add_argument('--encoding', required=True, choices=['bytes', 'hex'])
    export.add_argument('--private-format', required=True, choices=['seed', 'seed-public'])
    export.add_argument('--output', required=True, type=Path)
    merge = modes.add_parser('merge-dpapi')
    merge.add_argument('--host-bundle', required=True, type=Path)
    merge.add_argument('--base-credential', required=True, type=Path)
    merge.add_argument('--output', required=True, type=Path)
    audit = modes.add_parser('audit-dpapi')
    audit.add_argument('--credential', required=True, type=Path)
    audit.add_argument('--base-credential', type=Path)
    args = parser.parse_args()
    try:
        if args.mode in ('inspect', 'export-host'):
            identifier, decoded = unpack_record(read_private(args.record))
            if args.mode == 'inspect':
                print(json.dumps({'status': 'structure_decoded', 'identifier_length': len(identifier),
                                  'fields': inspection(decoded), 'key_pair_verified': False}))
                return 0
            host = host_bundle(identifier, decoded, args.seed_slot, args.public_slot,
                               args.encoding, args.private_format)
            write_host(args.output, json.dumps(host, separators=(',', ':')).encode())
        else:
            if sys.platform != 'win32':
                raise ValueError('dpapi_requires_windows')
            from package_cloned_identity import dpapi_unprotect, dpapi_protect
            if args.mode == 'audit-dpapi':
                record = json.loads(dpapi_unprotect(read_private(args.credential)))
                base = (json.loads(dpapi_unprotect(read_private(args.base_credential)))
                        if args.base_credential else None)
                print(json.dumps(audit_import(record, base)))
                return 0
            host = json.loads(read_private(args.host_bundle))
            base = json.loads(dpapi_unprotect(read_private(args.base_credential)))
            updated = merge_host(base, host)
            protected = dpapi_protect(json.dumps(updated, separators=(',', ':')).encode())
            with args.output.open('xb') as stream:
                stream.write(protected)
        print(json.dumps({'status': 'new_host_bundle_written' if args.mode == 'export-host' else 'new_import_written',
                          'key_pair_verified': True, 'receiver_acceptance_verified': False}))
        return 0
    except ImportError:
        print('{"status":"crypto_dependency_unavailable","converted":false}')
        return 2
    except Exception:
        print('{"status":"conversion_failed","receiver_acceptance_verified":false}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
