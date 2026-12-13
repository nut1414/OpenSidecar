"""Parse raw USB descriptor blobs (device + configurations) into readable lines.

Input: a file with concatenated descriptors (Linux sysfs `descriptors`, or the
output of win_usb_descriptors.py). Prints interfaces, endpoints, IADs and CDC
functional descriptors (header/union/ethernet/NCM).
"""
import struct
import sys

CDC_SUBTYPES = {0x00: 'Header', 0x06: 'Union', 0x0f: 'Ethernet', 0x1a: 'NCM'}


def describe(data):
    offset = 0
    lines = []
    while offset + 2 <= len(data):
        length, kind = data[offset], data[offset + 1]
        if length < 2:
            lines.append(f'  !! bad descriptor length {length} at {offset}')
            break
        d = data[offset:offset + length]
        if kind == 1:
            vid, pid = struct.unpack_from('<HH', d, 8)
            lines.append(f'DEVICE class={d[4]:02x}/{d[5]:02x}/{d[6]:02x} vid={vid:04x} pid={pid:04x} configs={d[17]}')
        elif kind == 2:
            total, = struct.unpack_from('<H', d, 2)
            lines.append(f'CONFIG value={d[5]} interfaces={d[4]} total={total} attr={d[7]:02x} maxpower={d[8] * 2}mA')
        elif kind == 4:
            lines.append(f'  INTERFACE {d[2]} alt={d[3]} eps={d[4]} class={d[5]:02x}/{d[6]:02x}/{d[7]:02x}')
        elif kind == 5:
            size, = struct.unpack_from('<H', d, 4)
            kinds = ['control', 'iso', 'bulk', 'interrupt']
            lines.append(f'    ENDPOINT 0x{d[2]:02x} {kinds[d[3] & 3]} maxpacket={size} interval={d[6]}')
        elif kind == 11:
            lines.append(f'  IAD first={d[2]} count={d[3]} class={d[4]:02x}/{d[5]:02x}/{d[6]:02x}')
        elif kind == 0x24:
            name = CDC_SUBTYPES.get(d[2], f'subtype {d[2]:02x}')
            extra = ''
            if d[2] == 0x06:
                extra = f' control={d[3]} subordinate={list(d[4:])}'
            elif d[2] == 0x0f:
                maxseg, = struct.unpack_from('<H', d, 8)
                extra = f' mac_string={d[3]} max_segment={maxseg}'
            elif d[2] == 0x1a:
                extra = f' ncm_version={d[4]:02x}{d[3]:02x} caps={d[5]:02x}'
            lines.append(f'    CDC {name}{extra}')
        else:
            lines.append(f'  descriptor type 0x{kind:02x} len {length}')
        offset += length
    return lines


if __name__ == '__main__':
    print('\n'.join(describe(open(sys.argv[1], 'rb').read())))
