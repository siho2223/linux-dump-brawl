#!/usr/bin/env python3
"""Sanity-check a dumped shared object: is it real, decrypted code?

Answers the two questions that matter after a memory dump:

  1. is the file a valid ELF of the expected architecture?
  2. is the code decrypted, or still packed/encrypted (entropy ~8.0)?

Usage:
  python3 check_dump.py libg.so
  python3 check_dump.py libg.so --window 0x100000 -v
"""
import argparse
import collections
import math
import struct
import sys


def entropy(buf):
    if not buf:
        return 0.0
    counts = collections.Counter(buf)
    n = len(buf)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


ARCH = {0x28: "arm32", 0xB7: "aarch64", 0x03: "x86", 0x3E: "x86_64"}

# common aarch64 prologues / arm32 push sequences
A64_PROLOGUES = {
    "stp x29,x30,[sp,#-N]!": b"\xfd\x7b\xbf\xa9",
    "stp x29,x30,[sp,#-N]":  b"\xfd\x7b\xbd\xa9",
    "sub sp,sp,#N":          b"\xff\x43\x00\xd1",
}
ARM32_PROLOGUES = {
    "push {...,lr}": b"\x00\x48\x2d\xe9",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--window", default="0x100000",
                    help="entropy window size (default 0x100000)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    data = open(args.path, "rb").read()
    W = int(args.window, 0)
    print(f"file  : {args.path}")
    print(f"size  : {len(data)} bytes")

    if data[:4] != b"\x7fELF":
        print("ELF   : NO — not an ELF file")
        sys.exit(1)

    cls = 32 if data[4] == 1 else 64
    mach = struct.unpack_from("<H", data, 18)[0]
    etype = struct.unpack_from("<H", data, 16)[0]
    phoff = struct.unpack_from("<I" if cls == 32 else "<Q", data, 28 if cls == 32 else 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 42 if cls == 32 else 54)
    print(f"ELF   : class {cls}, machine {ARCH.get(mach, hex(mach))}, "
          f"type {'EXEC' if etype == 2 else 'DYN' if etype == 3 else etype}")

    # PT_LOAD summary
    loads = []
    for i in range(phnum):
        base = phoff + i * phentsize
        if base + 56 > len(data):
            break
        p_type = struct.unpack_from("<I", data, base)[0]
        if p_type != 1:
            continue
        if cls == 64:
            # p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz
            flags = struct.unpack_from("<I", data, base + 4)[0]
            p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from("<QQQQ", data, base + 8)
        else:
            p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from("<IIII", data, base + 4)
            flags = struct.unpack_from("<I", data, base + 24)[0]
        loads.append((p_offset, p_vaddr, p_filesz, flags))

    if args.verbose:
        for off, va, fs, fl in loads:
            rwx = "".join(c if fl & m else "-" for c, m in (("r", 4), ("w", 2), ("x", 1)))
            print(f"  PT_LOAD off={off:#010x} vaddr={va:#010x} "
                  f"filesz={fs:#010x} {rwx}")
    print(f"PT_LOAD: {len(loads)} segments")

    # entropy of the executable range, windowed
    ex = [l for l in loads if l[3] & 1]
    if not ex:
        print("no executable PT_LOAD — cannot judge code")
        return
    start = ex[0][0]
    end = ex[-1][0] + ex[-1][2]
    spans = []
    for pos in range(start, max(start + 1, end - W), W):
        spans.append((pos, entropy(data[pos:pos + W])))
    if spans:
        peak = max(e for _, e in spans)
        print(f"code  : {start:#x}..{end:#x}, "
              f"entropy min {min(e for _, e in spans):.2f} "
              f"mean {sum(e for _, e in spans) / len(spans):.2f} "
              f"peak {peak:.2f}")
        if args.verbose:
            for pos, e in spans:
                bar = "#" * int(e * 8)
                print(f"  {pos:#010x} {e:5.2f} {bar}")
    else:
        peak = entropy(data[start:end])
        print(f"code  : entropy {peak:.2f}")

    # prologue census
    for name, pat in {**A64_PROLOGUES, **ARM32_PROLOGUES}.items():
        c = data.count(pat)
        if c:
            print(f"prologues {name:24} {c}")

    print()
    if peak > 7.5:
        print("verdict: PACKED / ENCRYPTED — entropy too high, dump is useless")
        print("         the library was not decrypted yet, or the dump read "
              "the wrong mapping")
        sys.exit(2)
    print("verdict: looks like real code — entropy in normal range")


if __name__ == "__main__":
    main()
