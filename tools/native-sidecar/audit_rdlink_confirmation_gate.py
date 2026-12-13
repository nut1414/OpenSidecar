"""Reproduce the conditional confirmation gate in hash-pinned 23H128 rapportd.

Public firmware only. Does not inspect credentials or send protocol requests.
"""
import argparse
import hashlib
import json
import struct

from inspect_receiver_selectors import instructions, load, metadata

RAPPORTD_HASH = '252a5458575883d390668431b3fd2277d6869fe530ca3269e0a79287ab610f2f'


def audit(path):
    data, sections, segments, _, base, _ = load(path)
    if hashlib.sha256(data).hexdigest() != RAPPORTD_HASH:
        raise ValueError('Expected the exact 23H128 rapportd image')

    def offset(address, size):
        for _, vm, file_offset, length in segments:
            if vm <= address and address + size <= vm + length:
                return file_offset + address - vm
        raise ValueError('Address outside file-backed segment')

    def literal(address):
        section, length, _ = sections[b'__cfstring']
        if not section <= address <= section + length - 32:
            raise ValueError('Expected a complete CFString record')
        raw, size = struct.unpack_from('<QQ', data, offset(address + 16, 16))
        if raw >> 62 & 1 or not 0 < size < 256:
            raise ValueError('Unsupported CFString pointer or length')
        target = base + (raw & (0xffffffff if raw >> 63 else (1 << 43) - 1))
        start = offset(target, size + 1)
        if data[start + size] != 0:
            raise ValueError('Expected terminated CFString text')
        return data[start:start + size].decode('utf-8')

    names = metadata(path, 'RPRemoteDisplayDaemon')['classes']
    daemon = next(row for row in names if row['class'] == 'RPRemoteDisplayDaemon')
    if not any(row == {'selector': '_serverHandleSessionStartWithID:netCnx:completion:',
                       'implementation': '0x1000bbca4'} for row in daemon['methods']):
        raise ValueError('Method attribution mismatch')
    if {'name': '_deviceConfirmedIdentifier', 'offset': '0x258'} not in daemon['ivars']:
        raise ValueError('Ivar attribution mismatch')

    decoded = {address: (mnemonic, operand) for address, _, mnemonic, operand in
               instructions(data, sections, b'__text', 0x1000bbdec, 0x1000bbe94)}
    expected = {
        0x1000bbdf0: ('bl', '#0x100180b20'),  # serviceType
        0x1000bbdfc: ('mov', 'x23, x0'),
        0x1000bbe14: ('bl', '#0x10017e4c0'),  # peer model
        0x1000bbe24: ('bl', '#0x100172ac8'),  # device-class conversion
        0x1000bbe34: ('cmp', 'w24, #4'),
        0x1000bbe38: ('b.ne', '#0x1000bbe90'),
        0x1000bbe3c: ('adrp', 'x2, #0x100207000'),
        0x1000bbe40: ('add', 'x2, x2, #0xc20'),
        0x1000bbe44: ('mov', 'x0, x23'),
        0x1000bbe48: ('bl', '#0x10017dae0'),  # isEqualToString:
        0x1000bbe4c: ('cbz', 'w0, #0x1000bbe90'),
        0x1000bbe64: ('bl', '#0x100185580'),  # verifiedIdentity
        0x1000bbe78: ('ldr', 'x0, [x25, #0x258]'),
        0x1000bbe7c: ('cbz', 'x0, #0x1000bc0a4'),
        0x1000bbe84: ('bl', '#0x10017dae0'),
        0x1000bbe88: ('cbz', 'w0, #0x1000bc0a4'),
        0x1000bbe90: ('ldr', 'x0, [x25, #0x1f8]'),
    }
    for address, instruction in expected.items():
        if decoded.get(address) != instruction:
            raise ValueError(f'Instruction mismatch at {address:#x}')
    guarded_service, fallback = literal(0x100207c20), literal(0x100203320)
    if guarded_service != 'com.apple.continuitycapture' or fallback != '_rdlink._tcp':
        raise ValueError('Service literal mismatch')
    return {'status': 'verified', 'sha256': RAPPORTD_HASH,
            'checked_instructions': len(expected), 'guarded_service': guarded_service,
            'fallback_service': fallback, 'required_peer_model_class_value': 4,
            'service_mismatch_skips_confirmation_comparison': True,
            'sidecar_admission_proven': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args.image)))
    except (ValueError, KeyError, StopIteration, struct.error) as error:
        parser.exit(1, f'Audit rejected input: {error}\n')
