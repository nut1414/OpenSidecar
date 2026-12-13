"""Find direct AArch64 BL call sites to selected 22H352 AVConference symbols."""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "artifacts" / "auth-session"))
from read_cache import Cache  # noqa: E402

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
except ImportError:  # direct-call locations are still useful without Capstone
    Cs = None


def signed26(value: int) -> int:
    return value - (1 << 26) if value & (1 << 25) else value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache-root", type=Path, default=Path("artifacts/auth-session/ipad18-22H352/dsc-verified"))
    parser.add_argument("--start", type=lambda s: int(s, 0), default=0x1E1A00000)
    parser.add_argument("--end", type=lambda s: int(s, 0), default=0x1E2040000)
    parser.add_argument("--target", type=lambda s: int(s, 0), action="append", required=True)
    parser.add_argument("--disassemble", action="store_true", help="show a small window around each caller")
    parser.add_argument("--dump", nargs=2, metavar=("ADDRESS", "SIZE"), type=lambda s: int(s, 0), help="disassemble an exact mapped byte range (maximum 1024 bytes)")
    parser.add_argument("--search-register", nargs=3, metavar=("ADDRESS", "SIZE", "REGISTER"), help="show decoded instructions mentioning a register in a bounded range")
    args = parser.parse_args()

    targets = set(args.target)
    cache = Cache(args.cache_root)
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if args.disassemble and Cs else None
    if args.dump:
        if not Cs:
            parser.error("Capstone is required for --dump")
        address, size = args.dump
        code = cache.read(address, size)
        for insn in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(code, address):
            print(f"{insn.address:#x}: {insn.mnemonic} {insn.op_str}")
    if args.search_register:
        if not Cs:
            parser.error("Capstone is required for --search-register")
        address, size = (int(v, 0) for v in args.search_register[:2])
        register = args.search_register[2]
        if size <= 0:
            parser.error("search size must be positive")
        decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        while size:
            chunk_size = min(size, 1024)
            code = cache.read(address, chunk_size)
            for insn in decoder.disasm(code, address):
                if register in insn.op_str.split(", ") or register in insn.op_str.split():
                    print(f"{insn.address:#x}: {insn.mnemonic} {insn.op_str}")
            address += chunk_size
            size -= chunk_size
    found: dict[int, list[int]] = {target: [] for target in targets}
    for start, end, fileoff, path in cache.maps:
        lo, hi = max(start, args.start), min(end, args.end)
        lo = (lo + 3) & ~3
        hi &= ~3
        if lo >= hi:
            continue
        with path.open("rb") as stream:
            stream.seek(fileoff + lo - start)
            address = lo
            remaining = hi - lo
            while remaining:
                data = stream.read(min(1 << 20, remaining))
                if not data:
                    raise RuntimeError(f"short read at {address:#x}")
                usable = len(data) & ~3
                for offset in range(0, usable, 4):
                    word = struct.unpack_from("<I", data, offset)[0]
                    if word & 0xFC000000 == 0x94000000:
                        destination = address + offset + (signed26(word & 0x03FFFFFF) << 2)
                        if destination in targets:
                            found[destination].append(address + offset)
                address += usable
                remaining -= usable

    for target, sites in found.items():
        print(f"target {target:#x}: {len(sites)} direct BL caller(s)")
        for site in sites:
            print(f"  {site:#x}")
            if decoder:
                base = site - 0x20
                code = cache.read(base, 0x60)
                for insn in decoder.disasm(code, base):
                    marker = "=>" if insn.address == site else "  "
                    print(f"    {marker} {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
