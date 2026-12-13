"""Check the exact 23H128 RDLink advertiser interface-selection predicate."""
import argparse
import json
import struct
from inspect_receiver_selectors import load, metadata, instructions


def audit(path):
    data, sections, _, other, _, _ = load(path)
    classes = metadata(path, 'RPRemoteDisplayDaemon')['classes']
    methods = {m['selector']: m['implementation'] for c in classes
               if c['class'] == 'RPRemoteDisplayDaemon' for m in c['methods']}
    if methods.get('_serverDirectLinkInterfaceIndex') != '0x1000bc87c':
        raise ValueError('Interface selector implementation mismatch')
    observed = {a: (m, o) for a, _, m, o in instructions(
        data, sections, b'__text', 0x1000bc87c, 0x1000bc9b0)}
    expected = {
        0x1000bc89c: ('mov', 'x0, #0'),
        0x1000bc8a0: ('mov', 'w1, #0'),
        0x1000bc8a4: ('bl', '#0x100172a48'),
        0x1000bc8f8: ('ldr', 'x1, [x19, #8]'),
        0x1000bc91c: ('bl', '#0x100173018'),
        0x1000bc924: ('tbnz', 'w8, #0x1d, #0x1000bc938'),
        0x1000bc928: ('stur', 'wzr, [x29, #-0x1c]'),
        0x1000bc92c: ('ldr', 'x19, [x19]'),
        0x1000bc930: ('cbnz', 'x19, #0x1000bc8f0'),
        0x1000bc994: ('bl', '#0x100172f78'),
        0x1000bc998: ('ldur', 'w0, [x29, #-0x1c]'),
    }
    if any(observed.get(a) != v for a, v in expected.items()):
        raise ValueError('Interface selection instruction mismatch')
    # This pinned image uses 16-byte authenticated stubs, indirect index 0.
    stubs = sections[b'__auth_stubs']
    symoff, _, stroff, _ = struct.unpack('<4I', other[2])
    indirect = struct.unpack('<18I', other[11])[12]
    imports = {0x100172a48: '_CreateUsableInterfaceList',
               0x100173018: '_SocketGetInterfaceInfo',
               0x100172f78: '_ReleaseUsableInterfaceList'}
    for address, name in imports.items():
        if not stubs[0] <= address < stubs[0] + stubs[1] or (address-stubs[0]) % 16:
            raise ValueError('Stub range mismatch')
        index, = struct.unpack_from('<I', data, indirect+4*((address-stubs[0])//16))
        string_index, = struct.unpack_from('<I', data, symoff+16*index)
        start = stroff + string_index
        if data[start:data.index(b'\0', start)].decode() != name:
            raise ValueError('Imported interface helper mismatch')
    return {'status': 'verified', 'checked_instructions': len(expected),
            'checked_imports': len(imports), 'interface_flags_required_bit': 29,
            'interface_index_determined_at_runtime': True,
            'usb_data5_selection_proven': False, 'remote_activation_proven': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    print(json.dumps(audit(parser.parse_args().image)))
