"""Offline selector-call inspection for the three retained 23H128 receiver images.

Requires capstone==5.0.6. Input is public firmware, never a credential or log.
Only direct branches to the recognized Objective-C stub shape are attributed.
"""
import argparse, bisect, hashlib, json, re, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HASHES = {
    "252a5458575883d390668431b3fd2277d6869fe530ca3269e0a79287ab610f2f",
    "a6c52bcf1770755fe49a08d284d27ffe8c5501b0ff1628210a1b6e2ea4ff1da6",
    "4cbdba883bbcfadae4be35ad13b999ee3db7f378b2e985b766d2fc6585a03ded",
}

def load(path):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() not in HASHES:
        raise ValueError("not a hash-verified 23H128 receiver image")
    magic, cpu, subtype, _, commands, command_bytes, _, _ = struct.unpack_from("<8I", data)
    if magic != 0xfeedfacf or cpu != 0x100000c or subtype & 0xffffff != 2:
        raise ValueError("expected arm64e Mach-O")
    sections, segments, other = {}, [], {}
    position = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<II", data, position)
        if size < 8 or position + size > 32 + command_bytes:
            raise ValueError("invalid load command")
        if command == 0x19:
            name, vmaddr, vmsize, offset, length, _, _, count, _ = struct.unpack_from("<16sQQQQIIII", data, position + 8)
            name = name.rstrip(b"\0")
            segments.append((name, vmaddr, offset, length))
            for index in range(count):
                raw = struct.unpack_from("<16s16sQQ8I", data, position + 72 + 80 * index)
                sections[raw[0].rstrip(b"\0")] = (raw[2], raw[3], raw[4])
        else:
            other[command] = data[position + 8:position + size]
        position += size
    image = next(row[1] for row in segments if row[0] == b"__TEXT")
    offset, size = struct.unpack("<II", other[0x26])
    starts, addr, shift, delta = [], image, 0, 0
    for byte in data[offset:offset+size]:
        delta |= (byte & 127) << shift
        if byte & 128:
            shift += 7
            continue
        if not delta:
            break
        addr += delta
        starts.append(addr)
        shift = delta = 0
    return data, sections, segments, other, image, starts

def instructions(data, sections, section, begin=None, end=None):
    base, size, offset = sections[section]
    begin = base if begin is None else begin
    end = base + size if end is None else end
    if not base <= begin <= end <= base + size:
        raise ValueError("instruction window outside section")
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.skipdata = True
    return cs.disasm_lite(data[offset+begin-base:offset+end-base], begin)


def metadata(path, class_prefix):
    """Read local class methods/ivars; reject binds and unwalked pointer slots."""
    data, sections, segments, other, base, _ = load(path)
    def offset(address, size=1):
        for _, vm, file_offset, length in segments:
            if vm <= address and address + size <= vm + length:
                return file_offset + address - vm
        raise ValueError(f"metadata outside file-backed segments: {address:#x}")
    def unpack(address, fmt="<Q"):
        return struct.unpack_from(fmt, data, offset(address, struct.calcsize(fmt)))[0]
    fixup_offset, _ = struct.unpack("<II", other[0x80000034])
    starts_offset, = struct.unpack_from("<I", data, fixup_offset + 4)
    start = fixup_offset + starts_offset
    count, = struct.unpack_from("<I", data, start)
    if count != len(segments):
        raise ValueError("fixup segment count mismatch")
    slots = set()
    for i, (_, vm, _, length) in enumerate(segments):
        relative, = struct.unpack_from("<I", data, start + 4 + 4*i)
        if not relative:
            continue
        info = start + relative
        size, page_size, fmt, segment_offset, _, pages = struct.unpack_from("<IHHQIH", data, info)
        if fmt != 12 or page_size not in (4096, 16384) or size < 22 + pages*2 or vm != base + segment_offset:
            raise ValueError("unsupported fixup layout")
        for page in range(pages):
            first, = struct.unpack_from("<H", data, info + 22 + page*2)
            if first == 0xffff:
                continue
            if first & 0x8000:
                raise ValueError("multi-start page unsupported")
            cursor = page*page_size + first
            while True:
                address = vm + cursor
                if address in slots or cursor + 8 > length or cursor // page_size != page:
                    raise ValueError("invalid fixup chain")
                slots.add(address)
                raw = unpack(address)
                step = (raw >> 51) & 0x7ff
                if not step:
                    break
                cursor += step*8
    def pointer(address):
        raw = unpack(address)
        if not raw:
            return 0
        if address not in slots or raw >> 62 & 1:
            raise ValueError("metadata pointer is bound or not in fixup chain")
        target = base + (raw & (0xffffffff if raw >> 63 else (1 << 43)-1))
        if not raw >> 63:
            target |= ((raw >> 43) & 0xff) << 56
        offset(target)
        return target
    def string(address):
        position = offset(address)
        end = data.find(b"\0", position, position + 4096)
        if end < 0:
            raise ValueError("unterminated metadata string")
        return data[position:end].decode("utf-8")
    result = []
    address, size, _ = sections[b"__objc_classlist"]
    for slot in range(address, address + size, 8):
        cls = pointer(slot)
        ro = pointer(cls + 32) & ~7
        name = string(pointer(ro + 24))
        if not name.startswith(class_prefix):
            continue
        row = {"class": name, "methods": [], "ivars": []}
        methods = pointer(ro + 32)
        if methods:
            flags, count = unpack(methods, "<I"), unpack(methods + 4, "<I")
            stride = flags & 0xffff
            if stride not in (12, 24) or count > 10000:
                raise ValueError("unsupported method list")
            for i in range(count):
                record = methods + 8 + i*stride
                if flags & 0x80000000:
                    imp = record + 8 + unpack(record + 8, "<i")
                    ref = record + unpack(record, "<i")
                    selector = string(ref if flags & 0x40000000 else pointer(ref))
                else:
                    imp, selector = pointer(record + 16), string(pointer(record))
                row["methods"].append({"selector": selector, "implementation": hex(imp)})
        ivars = pointer(ro + 48)
        if ivars:
            stride, count = unpack(ivars, "<I"), unpack(ivars + 4, "<I")
            if stride != 32 or count > 10000:
                raise ValueError("unsupported ivar list")
            for i in range(count):
                record = ivars + 8 + i*stride
                row["ivars"].append({"name": string(pointer(record + 8)), "offset": hex(unpack(pointer(record), "<I"))})
        result.append(row)
    return {"sha256": hashlib.sha256(data).hexdigest(), "classes": result}

def scan(path, labels):
    data, sections, segments, other, base, starts = load(path)
    refs_base, refs_size, refs_offset = sections[b"__objc_selrefs"]
    name_base, name_size, name_offset = sections[b"__objc_methname"]
    if not labels:
        labels = [v.decode("utf-8") for v in data[name_offset:name_offset+name_size].split(b"\0") if v]
    names = {}
    for label in labels:
        pattern = rb"(?<![^\0])" + re.escape(label.encode()) + rb"\0"
        matches = list(re.finditer(pattern, data[name_offset:name_offset+name_size]))
        for match in matches:
            names[name_base+match.start()] = label
    formats = {}
    fixup_offset, _ = struct.unpack("<II", other[0x80000034])
    starts_offset, = struct.unpack_from("<I", data, fixup_offset + 4)
    starts_ptr = fixup_offset + starts_offset
    count, = struct.unpack_from("<I", data, starts_ptr)
    for i in range(count):
        position, = struct.unpack_from("<I", data, starts_ptr+4+4*i)
        if position:
            _, _, fmt, segment_offset = struct.unpack_from("<IHHQ", data, starts_ptr+position)
            formats[segments[i][0].decode()] = fmt
    slots = {}
    if any(fmt != 12 for fmt in formats.values()):
        raise ValueError("unsupported chained-pointer format")
    for i in range(0, refs_size, 8):
        ptr, = struct.unpack_from("<Q", data, refs_offset+i)
        if ptr >> 62 & 1:
            continue
        candidates = [ptr, ptr & ((1<<43)-1), base + (ptr & ((1<<43)-1))]
        if ptr >> 63:
            candidates = [base + (ptr & 0xffffffff)]
        for candidate in candidates:
            if candidate in names:
                slots[refs_base+i] = names[candidate]
    stubs = {}
    pending = None
    for address, _, mnemonic, operand in instructions(data, sections, b"__objc_stubs"):
        if mnemonic == "adrp" and operand.startswith("x1, #"):
            pending = (address, int(operand.split("#")[1], 16))
        elif pending and address == pending[0]+4 and mnemonic == "ldr":
            match = re.fullmatch(r"x1, \[x1(?:, #(0x[0-9a-f]+|[0-9]+))?\]", operand)
            if match and pending[1]+int(match[1] or "0", 0) in slots:
                stubs[pending[0]] = slots[pending[1]+int(match[1] or "0", 0)]
    hits = []
    for address, _, mnemonic, operand in instructions(data, sections, b"__text"):
        if mnemonic not in ("b", "bl") or not operand.startswith("#"):
            continue
        target = int(operand[1:], 16)
        if target in stubs:
            idx = bisect.bisect_right(starts, address)-1
            if idx < 0 or idx + 1 >= len(starts):
                raise ValueError("missing function boundary")
            hits.append([stubs[target], hex(address), hex(starts[idx]), hex(starts[idx+1]), hex(target)])
    return {"sha256": hashlib.sha256(data).hexdigest(), "pointer_formats": formats,
            "selrefs": {hex(addr): name for addr, name in slots.items()},
            "stubs": {hex(addr): name for addr, name in stubs.items()}, "calls": hits}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("selectors", nargs="*")
    parser.add_argument("--window", nargs=2, type=lambda v: int(v, 0), metavar=("START", "END"))
    parser.add_argument("--class-prefix", help="Inspect local instance-method and ivar metadata instead of calls")
    args = parser.parse_args()
    if args.class_prefix is not None:
        if args.window or args.selectors:
            parser.error("metadata mode cannot be combined with calls or a window")
        print(json.dumps(metadata(args.image, args.class_prefix)))
        sys.exit(0)
    result = scan(args.image, args.selectors)
    if args.window:
        begin, end = args.window
        if begin % 4 or end % 4 or not 0 < end - begin <= 4096:
            parser.error("window must be aligned and contain at most 4096 bytes")
        data, sections, _, _, _, _ = load(args.image)
        stubs = result["stubs"]
        print("sha256=" + result["sha256"])
        for address, size, mnemonic, operand in instructions(data, sections, b"__text", begin, end):
            if mnemonic == ".byte":
                raise ValueError("undecoded instruction in window")
            label = stubs.get(hex(int(operand[1:], 16)), "") if mnemonic in ("b", "bl") and operand.startswith("#") else ""
            print(f"{address:#x}: {mnemonic} {operand}" + (f" ; {label}" if label else ""))
    else:
        print(json.dumps(result))
