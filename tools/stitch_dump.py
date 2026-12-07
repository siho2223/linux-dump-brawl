#!/usr/bin/env python3
"""Stitch /proc/<pid>/mem segments back into a single shared-object file.

Input: a dump directory produced by tools/dump_lib.sh — it contains
  maps.txt                     the process memory map
  <lib>_<addr>_<perms>.bin     raw segments, one file per mapping

Output: one .so per library found, reconstructed by placing every segment at
its file offset (the `offset` column of maps). For a normal shared object the
first PT_LOAD has p_offset == 0, so maps offsets are valid file offsets.

No original .so is required: the ELF header lives at file offset 0 and is part
of the first mapping, so it is recovered from memory like everything else.
Optionally pass --base to keep header/dynamic/relocations from the on-disk
(possibly packed) file and only overwrite what was dumped.

Usage:
  python3 stitch_dump.py <dump_dir> [-o out.so] [-l libname.so] [-b base.so]
                        [--allow-holes]
"""
import argparse
import os
import re
import struct
import sys
from collections import defaultdict

PAGE = 4096


def parse_maps(path):
    """-> [(libname, start, end, perms, file_offset)]"""
    out = []
    with open(path, errors="replace") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 6:
                continue
            # path is everything from column 6 on (may contain spaces)
            try:
                head = line.split(None, 5)
                rng, perms, off = head[0], head[1], head[2]
                pathname = head[5].strip() if len(head) > 5 else ""
            except IndexError:
                continue
            if not pathname.endswith(".so"):
                continue
            try:
                a, b = (int(x, 16) for x in rng.split("-"))
                foff = int(off, 16)
            except ValueError:
                continue
            out.append((os.path.basename(pathname), a, b, perms, foff))
    return out


def seg_file(dump_dir, lib, addr, perms):
    stem = lib.replace(".", "_").replace("/", "_")
    return os.path.join(dump_dir, f"{stem}_{addr:x}_{perms}.bin")


def elf_check(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    cls = data[4]
    mach = struct.unpack_from("<H", data, 18)[0]
    names = {0x28: "arm32", 0xB7: "aarch64", 0x03: "x86", 0x3E: "x86_64"}
    return {"class": 32 if cls == 1 else 64, "machine": names.get(mach, hex(mach))}


def elf_span(data):
    """File size implied by the ELF program headers: max(p_offset + p_filesz)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    cls = data[4]
    if cls == 1:
        phoff = struct.unpack_from("<I", data, 28)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 42)
    else:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
    span = 0
    seen = 0
    for i in range(phnum):
        base = phoff + i * phentsize
        if base + 56 > len(data):
            break
        if struct.unpack_from("<I", data, base)[0] != 1:   # PT_LOAD
            continue
        if cls == 1:
            # ELF32: p_offset, p_vaddr, p_paddr, p_filesz, p_memsz
            p_offset, _v, _pa, p_filesz = struct.unpack_from("<IIII", data, base + 4)
        else:
            # ELF64: p_offset, p_vaddr, p_paddr, p_filesz, p_memsz
            p_offset, _v, _pa, p_filesz = struct.unpack_from("<QQQQ", data, base + 8)
        span = max(span, p_offset + p_filesz)
        seen += 1
    return span if seen else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dump_dir")
    ap.add_argument("-o", "--out", help="output file (default: <dir>/<lib>.stitched.so)")
    ap.add_argument("-l", "--lib", help="library basename to stitch (default: auto)")
    ap.add_argument("-b", "--base", help="optional on-disk .so used to fill non-dumped gaps")
    ap.add_argument("--allow-holes", action="store_true",
                    help="do not fail when some mapped regions are missing")
    args = ap.parse_args()

    maps_path = os.path.join(args.dump_dir, "maps.txt")
    if not os.path.exists(maps_path):
        sys.exit(f"no maps.txt in {args.dump_dir}")
    segs = parse_maps(maps_path)
    if not segs:
        sys.exit("maps.txt has no .so mappings")

    by_lib = defaultdict(list)
    for lib, a, b, perms, off in segs:
        by_lib[lib].append((a, b, perms, off))

    lib = args.lib
    if lib is None:
        # prefer the library that actually has segment files on disk
        scored = []
        for name, lst in by_lib.items():
            have = sum(1 for a, b, p, o in lst
                       if os.path.exists(seg_file(args.dump_dir, name, a, p)))
            scored.append((have, len(lst), name))
        scored.sort(reverse=True)
        if scored[0][0] == 0:
            sys.exit("no segment files found in dump dir")
        lib = scored[0][2]
        print(f"auto-selected library: {lib}")

    if lib not in by_lib:
        sys.exit(f"{lib} not present in maps.txt")

    lst = sorted(by_lib[lib])
    if args.base and os.path.exists(args.base):
        data = bytearray(open(args.base, "rb").read())
        print(f"base image: {args.base} ({len(data)} bytes)")
    else:
        size = max(o + (b - a) for a, b, p, o in lst)
        data = bytearray(size)
        data[0:4] = b"\x7fELF"   # marker only; real header comes from segment 0
        print(f"no base image: synthesizing {size}-byte file from maps")

    written = 0
    missing = []
    holes = []
    for a, b, perms, off in lst:
        fn = seg_file(args.dump_dir, lib, a, perms)
        if not os.path.exists(fn):
            missing.append((a, b, perms, off))
            continue
        blob = open(fn, "rb").read()
        n = min(b - a, len(blob))
        if n == 0:
            missing.append((a, b, perms, off))
            continue
        if n < b - a:
            holes.append((off + n, b - a - n))
        if off + n > len(data):
            data.extend(b"\x00" * (off + n - len(data)))
        data[off:off + n] = blob[:n]
        written += n

    print(f"segments in maps: {len(lst)}   written: {written} bytes   "
          f"missing: {len(missing)}   partial: {len(holes)}")

    info = elf_check(data)
    if info is None:
        print("WARN: result is not a valid ELF (header not dumped?)")
    else:
        print(f"ELF ok: class {info['class']}, machine {info['machine']}")
        span = elf_span(data)
        if span and span < len(data):
            trimmed = len(data) - span
            data = data[:span]
            print(f"trimmed {trimmed} bytes past the last PT_LOAD "
                  f"(file size now {len(data)})")

    if missing and not args.allow_holes:
        print(f"WARN: {len(missing)} mapped regions had no data "
              f"(rerun the dumper or pass --allow-holes)", file=sys.stderr)
    for a, b, perms, off in missing[:8]:
        print(f"  missing {a:#x}-{b:#x} {perms} file_off={off:#x}")

    out = args.out or os.path.join(args.dump_dir, lib + ".stitched.so")
    with open(out, "wb") as fh:
        fh.write(data)
    print(f"\nwrote: {out} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
