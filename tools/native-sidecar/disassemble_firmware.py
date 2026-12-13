"""Bounded, read-only ARM64 Mach-O disassembly without WSL.

Requires Capstone 5. Install it in an isolated directory and use --decoder-dir.
Only verified thin Mach-O files and their
file-backed __TEXT/__text section are accepted. This does not read device keys,
connect to the iPad, or establish protocol semantics from instruction names.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys


def code_range(data, start, count):
    if len(data) < 32 or data[:4] != bytes.fromhex("cffaedfe"):
        raise ValueError("A thin little-endian 64-bit Mach-O is required")
    if struct.unpack_from("<I", data, 4)[0] != 0x0100000C:
        raise ValueError("The binary must use ARM64")
    if start % 4 or not 1 <= count <= 16384:
        raise ValueError("Use an aligned start and 1..16384 instructions")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    limit = 32 + sizeofcmds
    if limit > len(data):
        raise ValueError("Truncated load commands")
    pos = 32
    candidates = []
    for _ in range(ncmds):
        if pos + 8 > limit:
            raise ValueError("Truncated load command")
        cmd, size = struct.unpack_from("<II", data, pos)
        if size < 8 or pos + size > limit:
            raise ValueError("Invalid load command length")
        if cmd == 0x19:
            if size < 72:
                raise ValueError("Truncated segment")
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            if 72 + 80 * nsects > size:
                raise ValueError("Truncated sections")
            for i in range(nsects):
                off = pos + 72 + 80 * i
                name = data[off:off + 16].split(b"\0")[0]
                segment = data[off + 16:off + 32].split(b"\0")[0]
                if (segment, name) != (b"__TEXT", b"__text"):
                    continue
                addr, length, fileoff = struct.unpack_from("<QQI", data, off + 32)
                if fileoff + length > len(data):
                    raise ValueError("Text section extends beyond source file")
                end = start + count * 4
                if addr <= start and end <= addr + length:
                    candidates.append(data[fileoff + start - addr:fileoff + end - addr])
        pos += size
    if pos != limit or len(candidates) != 1:
        raise ValueError("Range must fit exactly one file-backed text section")
    return candidates[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--start", type=lambda x: int(x, 0), required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--decoder-dir", type=Path)
    args = parser.parse_args()
    if args.output.resolve() == args.binary.resolve() or (
        args.output.exists() and args.output.samefile(args.binary)
    ):
        parser.error("Output must not overwrite the source binary")
    data = args.binary.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != args.sha256.lower():
        parser.error("Source SHA-256 does not match")
    try:
        code = code_range(data, args.start, args.count)
        if args.decoder_dir is not None:
            if not args.decoder_dir.is_dir():
                raise ValueError("Decoder directory does not exist")
            sys.path.insert(0, str(args.decoder_dir.resolve()))
        import capstone
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        instructions = list(decoder.disasm(code, args.start))
        if len(instructions) != args.count or any(
            item.address != args.start + i * 4 or item.size != 4
            for i, item in enumerate(instructions)
        ):
            raise ValueError("Decoder did not cover every source instruction")
    except (ValueError, ImportError) as exc:
        parser.error(str(exc))
    lines = []
    for item in instructions:
        operand = item.op_str.lstrip("#") if item.mnemonic in ("b", "bl") else item.op_str
        raw = " ".join(f"{byte:02x}" for byte in item.bytes)
        lines.append(f"0x{item.address:x}:  {raw}   {item.mnemonic}\t{operand}")
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"source_sha256": digest, "start": hex(args.start),
                      "instructions": args.count, "decoder": "Capstone",
                      "reported_module_version": capstone.__version__}))


if __name__ == "__main__":
    main()
