#!/system/bin/sh
# ============================================================================
# android-lib-dumper — dump decrypted/shared libraries out of a live process
# ============================================================================
# Reads a running process' /proc/<pid>/mem and copies every memory segment of
# the requested shared libraries into files, together with the process maps.
# Intended for libraries that are decrypted in memory at runtime (packers such
# as Titan / ECC2), where the on-disk .so is useless.
#
# MUST RUN AS ROOT.
#
# Usage:
#   su -c "sh dump_lib.sh"                       # defaults: brawlstars + libg.so
#   su -c "sh dump_lib.sh -p com.example.app"
#   su -c "sh dump_lib.sh -l libfoo.so -l libbar.so"
#   su -c "sh dump_lib.sh --all"                 # every mapped .so
#   su -c "sh dump_lib.sh -o /sdcard/dump"       # output dir
#   DUMP_PKG=com.x DUMP_WAIT_LIB=libg.so sh ... # env overrides
#
# Options:
#   -p PKG      package name (default: com.supercell.brawlstars)
#   -l LIB      library basename to dump; repeatable (default: libg.so)
#   -o DIR      output directory (default: /data/local/tmp/libdump)
#   -w LIB      wait until this lib appears in maps (default: first -l value)
#   --all       dump every shared object found in maps
#   -h          this help
#
# CRITICAL: this script must run under BUSYBOX sh, never under Android's mksh.
#   mksh does 32-bit integer arithmetic: $((0x714d27a000/4096)) == 316026
#   instead of 118805114, so dd reads a garbage address and you get empty
#   files or EIO. The script detects this and re-executes itself under a
#   busybox binary it finds on the device.
# ============================================================================

set -u

# ---------------------------------------------------------------- busybox ----
find_busybox() {
  for c in \
    "${BB:-}" \
    /data/adb/magisk/busybox \
    /data/adb/ksu/bin/busybox \
    /data/adb/ap/bin/busybox \
    /data/adb/modules/*/system/bin/busybox \
    /system/xbin/busybox \
    /system/bin/busybox \
    /sbin/busybox \
    $(command -v busybox 2>/dev/null)
  do
    [ -x "$c" ] && { echo "$c"; return 0; }
  done
  return 1
}

BB=$(find_busybox)
if [ -z "$BB" ]; then
  echo "!! busybox not found." >&2
  echo "   Android's mksh cannot do 64-bit arithmetic, so dd offsets would be" >&2
  echo "   wrong. Install Magisk (provides /data/adb/magisk/busybox) or busybox." >&2
  exit 4
fi

# self re-exec under busybox sh BEFORE touching positional parameters, because
# argument parsing shifts them away
if [ "${DUMP_REEXEC:-0}" != "1" ]; then
  case "$(readlink /proc/$$/exe 2>/dev/null)" in
    *busybox*) ;;
    *) DUMP_REEXEC=1 BB="$BB" exec "$BB" sh "$0" "$@" ;;
  esac
fi

# verify 64-bit arithmetic actually works
_chk=$($BB sh -c 'echo $((0x100000000/4096))' 2>/dev/null)
if [ "$_chk" != "1048576" ]; then
  echo "!! arithmetic self-check failed ($_chk != 1048576)" >&2
  echo "   refusing to dump: offsets would be wrong." >&2
  exit 4
fi

[ "$(id -u 2>/dev/null)" = "0" ] || { echo "!! must run as root" >&2; exit 5; }

# ---------------------------------------------------------------- options ----
OUT=${DUMP_OUT:-/data/local/tmp/libdump}
PKG=${DUMP_PKG:-com.supercell.brawlstars}
WAIT_LIB=${DUMP_WAIT_LIB:-}
ALL=0
LIBS=""

usage() {
  # print the whole banner: every leading '#' line after the shebang
  awk 'NR>1 {
         if ($0 !~ /^#/) exit
         line=$0; sub(/^# ?/, "", line)
         if (line ~ /^=+$/) next
         print line
       }' "$0"
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    -p) PKG=$2; shift 2 ;;
    -l) LIBS="$LIBS $2"; shift 2 ;;
    -o) OUT=$2; shift 2 ;;
    -w) WAIT_LIB=$2; shift 2 ;;
    --all) ALL=1; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) LIBS="$LIBS $1"; shift ;;
  esac
done

# ---------------------------------------------------------------- busybox ----
# (busybox detection and self re-exec happen at the very top, before the
#  option parser, so "$@" is still intact when we re-exec)

[ -z "$LIBS" ] && [ "$ALL" = 0 ] && LIBS="libg.so"
[ -z "$WAIT_LIB" ] && WAIT_LIB=$(echo $LIBS | $BB cut -d' ' -f1)

# ------------------------------------------------------------------ setup ----
$BB rm -rf "$OUT" 2>/dev/null
$BB mkdir -p "$OUT" || { echo "!! cannot create $OUT" >&2; exit 6; }

echo "package : $PKG"
echo "output  : $OUT"
echo "busybox : $BB"
[ "$ALL" = 1 ] && echo "mode    : all shared objects" || echo "libs    :$LIBS"

# -------------------------------------------------------------- find proc ----
P=""
i=0
while [ $i -lt 240 ]; do
  P=$($BB pidof "$PKG" 2>/dev/null)
  [ -n "$P" ] && break
  $BB sleep 0.5
  i=$((i+1))
done
[ -z "$P" ] && { echo "!! process $PKG not running" >&2; exit 1; }
P=$(echo "$P" | $BB tr ' ' '\n' | $BB head -1)   # first pid if several
echo "pid     : $P"

# ------------------------------------------------------------ wait for lib --
if [ "$ALL" = 0 ]; then
  echo "waiting for $WAIT_LIB in maps (max ~180s)..."
  i=0
  while [ $i -lt 900 ]; do
    $BB grep -q "$WAIT_LIB" /proc/$P/maps 2>/dev/null && break
    $BB kill -0 "$P" 2>/dev/null || {
      echo "!! process died before $WAIT_LIB was mapped" >&2
      $BB cp /proc/$P/maps "$OUT/maps_died.txt" 2>/dev/null
      exit 2
    }
    $BB sleep 0.2
    i=$((i+1))
  done
  [ $i -ge 900 ] && {
    echo "!! timeout: $WAIT_LIB never appeared in maps" >&2
    $BB cp /proc/$P/maps "$OUT/maps_timeout.txt" 2>/dev/null
    exit 3
  }
  echo "$WAIT_LIB is mapped"
fi

# ------------------------------------------------------------------- maps ----
$BB cp /proc/$P/maps "$OUT/maps.txt" || { echo "!! cannot read maps" >&2; exit 7; }
echo "maps snapshotted ($($BB wc -l < "$OUT/maps.txt") lines)"

if [ "$ALL" = 1 ]; then
  LIBS=$($BB awk '{ for (i=6; i<=NF; i++) if ($i ~ /\.so$/) print $i }' \
         "$OUT/maps.txt" 2>/dev/null | $BB xargs -r -n1 $BB basename | $BB sort -u)
  [ -z "$LIBS" ] && { echo "!! no .so in maps" >&2; exit 8; }
fi

# ------------------------------------------------------------------- dump ----
PAGESZ=$($BB getconf PAGESIZE 2>/dev/null || echo 4096)

dump_one_lib() {
  lib=$1
  name=$($BB echo "$lib" | $BB tr './' '__')
  $BB grep "$lib\$" "$OUT/maps.txt" | while read -r rng perms off dev inode rest; do
    # never try to read a non-readable mapping
    case "$perms" in
      *r*) ;;
      *) continue ;;
    esac
    a=${rng%%-*}
    b=${rng#*-}
    start=$(( 0x$a ))
    end=$(( 0x$b ))
    size=$(( end - start ))
    [ "$size" -le 0 ] && continue
    # align down: /proc/mem works on page boundaries
    skip=$(( start / PAGESZ ))
    cnt=$(( (size + PAGESZ - 1) / PAGESZ ))
    f="$OUT/${name}_${a}_${perms}.bin"
    if err=$($BB dd if=/proc/$P/mem of="$f" bs=$PAGESZ skip=$skip count=$cnt 2>&1); then
      got=$($BB stat -c %s "$f" 2>/dev/null || echo "?")
      [ "$got" = "0" ] && echo "  WARN ${a} ${perms} size=${size} -> 0 bytes (unmapped/unreadable page?)"
    else
      echo "  FAIL ${a} ${perms} size=${size}: $(echo "$err" | $BB tail -1)"
    fi
  done
}

for l in $LIBS; do
  echo "== $l"
  dump_one_lib "$l"
done

# ------------------------------------------------------------------ report ---
$BB find "$OUT" -name '*.bin' -type f | $BB wc -l > "$OUT/count.txt" 2>/dev/null
$BB du -sh "$OUT" 2>/dev/null
$BB ls -l "$OUT" > "$OUT/ls.txt" 2>/dev/null

echo "DONE -> $OUT"
echo "next: pull it, then run  python3 stitch_dump.py <dir>"
