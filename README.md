# android-lib-dumper

Pull **decrypted shared libraries out of a live Android process**.

Some Android apps ship their native libraries encrypted on disk and decrypt
them in memory at startup (packers like Titan / ECC2 / various commercial
protectors). The file inside the APK is then worse than useless — it is
high-entropy noise, and every analysis tool fails on it.

This toolkit solves that: it snapshots a running process' memory map, copies
every segment of the target library out of `/proc/<pid>/mem`, and stitches the
segments back into a valid, analysable `.so` — using nothing but a rooted
phone and a shell.

```
APK .so  (entropy 8.00, no code)          dumped .so (entropy ~6.7, real code)
      │                                          ▲
      │  app boots, unpacker decrypts in RAM    │
      └──────────────► process memory ───────────┘
                            │
                    dump_lib.sh + stitch_dump.py
```

## Requirements

- Root on the device (Magisk is the easiest way; a patched `boot.img`).
- **busybox on the device.** Magisk ships one at `/data/adb/magisk/busybox`.
  This is not optional — see [Why busybox](#why-busybox-is-not-optional).
- Python 3 on the host for `stitch_dump.py` / `check_dump.py`.

The scripts target `aarch64` but the logic is architecture-agnostic; `arm32`
and `x86*` dumps work too.

## Quick start

```sh
# 1. push the dumper
adb push tools/dump_lib.sh /data/local/tmp/

# 2. start the app, then dump one library (waits until it is mapped)
adb shell su -c "sh /data/local/tmp/dump_lib.sh -p com.example.app -l libg.so"

# 3. pull the raw segments
adb pull /data/local/tmp/libdump ./dump

# 4. stitch them into one .so
python3 tools/stitch_dump.py ./dump -o libg.decrypted.so

# 5. is it real code?
python3 tools/check_dump.py libg.decrypted.so
```

`check_dump.py` prints a verdict:

```
ELF   : class 64, machine aarch64, type DYN
PT_LOAD: 5 segments
code  : 0x0..0x154f904, entropy min 3.13 mean 6.28 peak 6.88
prologues stp x29,x30,[sp,#-N]!    1931
verdict: looks like real code — entropy in normal range
```

If you see `PACKED / ENCRYPTED` the library was still encrypted when you
dumped it — dump later in the app's startup, after the unpacker ran.

## dump_lib.sh

```
-p PKG      package name (default: com.supercell.brawlstars)
-l LIB      library basename to dump, repeatable (-l a.so -l b.so)
-o DIR      output directory (default: /data/local/tmp/libdump)
-w LIB      wait until this lib appears in maps
--all       dump every shared object in maps
-h          help
```

Environment overrides: `DUMP_PKG`, `DUMP_OUT`, `DUMP_WAIT_LIB`.

It waits for the process, waits for the library to appear in `/proc/<pid>/maps`
(that is when the unpacker has mapped it), snapshots the maps, then `dd`s every
readable segment. Progress and per-segment failures are printed; a zero-byte
segment is reported as `WARN` instead of silently ignored.

## stitch_dump.py

Reconstructs one `.so` from the dump directory:

- parses `maps.txt` for every mapping of the chosen library;
- places each segment at its **file offset** (the `offset` column of maps);
- auto-selects the library that actually has segments on disk;
- works with **no original `.so` at all** — the ELF header lives at file
  offset 0 and is recovered from memory like everything else;
- optionally `-b original.so` to keep non-dumped gaps (header, relocations)
  from the on-disk file;
- trims the tail past the last `PT_LOAD` so the geometry matches the real file;
- reports missing and partial regions.

## check_dump.py

Sanity check: validates the ELF header/arch, walks `PT_LOAD`s, and measures
windowed entropy over the executable range. Code has entropy around 6.0–7.0;
encrypted data sits at 7.9–8.0. Also counts common `aarch64` prologues
(`stp x29,x30,[sp,#-N]!`) — a decrypted library has thousands, a packed one has
zero.

## How it works

`/proc/<pid>/maps` describes the process address space line by line:

```
714cc84000-714d27a000 rwxp 00000000 103:11 918822  /data/app/.../lib/arm64/libg.so
714d27a000-714d27b000 r-xp 005f6000 103:11 918822  /data/app/.../lib/arm64/libg.so
```

The fourth column is the **file offset** of that mapping. For a normal shared
object the first `PT_LOAD` maps at file offset 0, so offsets from maps are valid
file offsets: read `[start, end)` from `/proc/<pid>/mem` and write it at
`offset` in the output file. Repeat for every mapping, done.

That is why the whole thing needs no knowledge of the packer: the decrypted
image is already laid out exactly as the loader expects.

## Why busybox is not optional

Android's `mksh` does **32-bit** integer arithmetic:

```
mksh:     $((0x714d27a000 / 4096))  ->  316026
busybox:  $((0x714d27a000 / 4096))  ->  118805114
```

A `dd skip=` computed in mksh points at a garbage address. The result is a
dump full of empty files and `I/O error` messages — and it looks like a
permissions problem, which sends you chasing SELinux for hours. The script
detects mksh, re-executes itself under busybox, and verifies 64-bit arithmetic
with a self-test before touching anything.

## Other things that look like bugs but are not

- `dd: /proc/<pid>/mem: I/O error` on a page that is not mapped — normal,
  the kernel refuses to read unmapped pages. Only mapped segments are dumped.
- `Permission denied` reading `/proc/<pid>/maps` — you are not root, or root
  was not granted to the shell. Note that **Magisk 31+ removed the interactive
  "grant root?" prompt**: access is granted ahead of time in the Superuser tab.
  For `adb shell` grant it to `com.android.shell`.
- Two dumps of the same library differ in `.data` — expected. `.data`/`.got`
  hold absolute pointers, which change with ASLR on every run. `.text` is
  identical except for bytes of any inline hooks that were installed (the
  branch target changes).
- A dumped file that is slightly shorter than the APK's — the tail past the
  last `PT_LOAD` is padding, it is trimmed on purpose.

## Notes on scope

Use this on devices you own and on applications you are allowed to analyse.
It is a memory-inspection tool; what you do with its output is up to you.

## License

MIT — see [LICENSE](LICENSE).
