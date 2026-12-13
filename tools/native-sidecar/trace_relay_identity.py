"""Offline, hash-pinned ARM64 SidecarRelay function inspection (no device access)."""
import argparse
import bisect
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "artifacts/protocol-analysis-python"))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from macholib.MachO import MachO

EXPECTED = "529b7fe52d512c11b7e468160c9aec95141905b649ca8d7240c93fc81c1c06eb"
BINARIES = {
    "SidecarRelay": EXPECTED,
    "rapportd": "025561e01090ae114d2e4066503044c7e8779f9a0cdda9ba66971a56aaf897bb",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", choices=BINARIES, default="SidecarRelay")
    parser.add_argument("--start", type=lambda v: int(v, 0), help="Only display instructions at or above this address")
    parser.add_argument("--end", type=lambda v: int(v, 0), help="Only display instructions below this address")
    parser.add_argument("addresses", nargs="+", type=lambda v: int(v, 0))
    args = parser.parse_args()
    path = ROOT / "artifacts/auth-session/ipad18-22H352/bin-raw" / args.binary
    expected = BINARIES[args.binary]
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Exact-build binary hash mismatch")
    headers = MachO(str(path)).headers
    if len(headers) != 1 or headers[0].header.cputype != 0x100000C:
        raise ValueError("Expected one ARM64 Mach-O slice")
    h = headers[0]
    sections = {s.sectname.rstrip(b'\0').decode(): s
                for lc, _, ss in h.commands if lc.cmd == 0x19 for s in ss}
    base = next(c.vmaddr for lc, c, _ in h.commands if lc.cmd == 0x19 and c.segname.rstrip(b'\0') == b'__TEXT')
    starts_command = next(c for lc, c, _ in h.commands if lc.cmd == 0x26)
    raw = data[h.offset + starts_command.dataoff:h.offset + starts_command.dataoff + starts_command.datasize]
    starts, position, address = [], 0, base
    while position < len(raw):
        value, shift = 0, 0
        while True:
            if position >= len(raw) or shift > 63:
                raise ValueError("Malformed function-start ULEB")
            b = raw[position]; position += 1
            value |= (b & 127) << shift
            if not b & 128:
                break
            shift += 7
        if not value:
            break
        address += value
        starts.append(address)
    sym = next(c for lc, c, _ in h.commands if lc.cmd == 2)
    symbols = []
    for i in range(sym.nsyms):
        string_index, _, _, _, value = struct.unpack_from('<IBBHQ', data, h.offset + sym.symoff + i * 16)
        start = h.offset + sym.stroff + string_index
        end = data.find(b'\0', start, h.offset + sym.stroff + sym.strsize)
        if end < 0:
            raise ValueError("Unterminated symbol")
        symbols.append((value, data[start:end].decode('utf-8', 'replace')))
    names = {value: name for value, name in symbols if value}
    dynamic = next(c for lc, c, _ in h.commands if lc.cmd == 0xb)
    for section in sections.values():
        if section.flags & 0xff != 8 or not section.reserved2:
            continue
        for i in range(section.size // section.reserved2):
            index, = struct.unpack_from('<I', data, h.offset + dynamic.indirectsymoff + 4 * (section.reserved1 + i))
            if index < len(symbols):
                names[section.addr + i * section.reserved2] = symbols[index][1]
    text = sections['__text']
    disassembler = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    inventory = ROOT / "artifacts/auth-session/pairing-caller-20261011" / f"ipad18-{args.binary}-objc.txt"
    selector_refs = {int(a, 16): name for a, name in re.findall(
        r"^(0x[0-9a-fA-F]+) => 0x[0-9a-fA-F]+: ([^\r\n]+)",
        inventory.read_text(encoding="utf-8"), re.MULTILINE)}
    # Annotate only the exact ADRP x1 / LDR x1 selector-load stub shape.
    # These names come from the retained same-build ObjC inventory.
    def branch_name(target):
        if target in names:
            return names[target]
        for section in sections.values():
            if section.sectname.rstrip(b'\0') != b'__objc_stubs':
                continue
            if not section.addr <= target < section.addr + section.size - 8:
                continue
            offset = h.offset + section.offset + target - section.addr
            stub = list(disassembler.disasm(data[offset:offset + 8], target))
            if len(stub) != 2 or stub[0].mnemonic != 'adrp' or stub[1].mnemonic != 'ldr':
                continue
            page = re.fullmatch(r'x1, #0x([0-9a-f]+)', stub[0].op_str)
            disp = re.fullmatch(r'x1, \[x1(?:, #0x([0-9a-f]+))?\]', stub[1].op_str)
            if page and disp:
                slot = int(page[1], 16) + int(disp[1] or '0', 16)
                if slot in selector_refs:
                    return f"objc_msgSend${selector_refs[slot]} (selref {slot:#x})"
        return ''
    print("binary_sha256=" + expected)
    for target in args.addresses:
        index = bisect.bisect_right(starts, target) - 1
        if index < 0 or index + 1 >= len(starts):
            raise ValueError("No complete function bounds")
        begin, end = starts[index:index + 2]
        if begin < text.addr or end > text.addr + text.size or end - begin > 16384:
            raise ValueError("Function outside bounded text range")
        offset = h.offset + text.offset + begin - text.addr
        code = data[offset:offset + end - begin]
        instructions = list(disassembler.disasm(code, begin))
        if sum(ins.size for ins in instructions) != len(code):
            raise ValueError("Function did not fully decode")
        print(f"FUNCTION {begin:#x}..{end:#x} {names.get(begin, '')}")
        for ins in instructions:
            if args.start is not None and ins.address < args.start:
                continue
            if args.end is not None and ins.address >= args.end:
                continue
            note = ''
            if ins.mnemonic in ('bl', 'b') and ins.op_str.startswith('#0x'):
                note = branch_name(int(ins.op_str[1:], 16))
            print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}" + (f" ; {note}" if note else ''))


if __name__ == '__main__':
    main()
