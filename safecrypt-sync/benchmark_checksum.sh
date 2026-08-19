#!/usr/bin/env bash
# Compares `sync-cli backup --checksum true` vs `--checksum false` on:
#   1. Performance — fresh copy, and a no-op re-sync (nothing changed).
#      Measured with wall-clock `time`, not the JSONL `duration_secs` —
#      that's gated by DEFAULT_POLL_INTERVAL (500ms), which swamps any
#      real hashing-time difference on a dataset this size.
#   2. Accuracy — a file whose *content* changed but whose mtime is forced
#      to nanosecond-identical to the destination's (via Python's
#      os.utime, not shell `touch -t`, which is only second-precision and
#      isn't good enough to prove this). Content-based (checksum) should
#      catch it; size+modtime cannot, by construction.
#
# Local-to-local only — real remotes add network latency on top of this,
# but the relative gap between modes and the accuracy behavior are what's
# being measured here.
#
# Usage: ./benchmark_checksum.sh [file_count] [file_size_kb]

set -u
cd "$(dirname "$0")/sync-cli"

FILE_COUNT="${1:-2000}"
FILE_SIZE_KB="${2:-500}"

echo "== build =="
cargo build --quiet 2>/tmp/benchmark_build.log || { cat /tmp/benchmark_build.log; exit 1; }
BIN=$(pwd)/target/debug/sync-cli

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/src"
mkdir -p "$SRC"

echo "== generating $FILE_COUNT files x ${FILE_SIZE_KB}KB test dataset =="
for i in $(seq 1 "$FILE_COUNT"); do
  dd if=/dev/urandom of="$SRC/file_$i.bin" bs=1024 count="$FILE_SIZE_KB" 2>/dev/null
done
TOTAL_MB=$(( FILE_COUNT * FILE_SIZE_KB / 1024 ))
echo "dataset: $FILE_COUNT files, ~${TOTAL_MB}MB total"

# Wall-clock a backup run; prints elapsed seconds to stdout, nothing else.
timed_backup() {
  local dst="$1" checksum="$2"
  local start end
  start=$(python3 -c 'import time; print(time.time())')
  "$BIN" backup "$SRC" "$dst" --checksum "$checksum" >/dev/null 2>&1
  end=$(python3 -c 'import time; print(time.time())')
  python3 -c "print(f'{$end - $start:.3f}')"
}

echo
echo "== PERFORMANCE: fresh copy =="
DST_CS="$WORK/dst_checksum"
DST_NOCS="$WORK/dst_nochecksum"

T_FRESH_CS=$(timed_backup "$DST_CS" true)
echo "checksum=true  fresh copy: ${T_FRESH_CS}s"
T_FRESH_NOCS=$(timed_backup "$DST_NOCS" false)
echo "checksum=false fresh copy: ${T_FRESH_NOCS}s"

echo
echo "== PERFORMANCE: re-sync, nothing changed =="
T_RESYNC_CS=$(timed_backup "$DST_CS" true)
echo "checksum=true  no-op re-sync: ${T_RESYNC_CS}s"
T_RESYNC_NOCS=$(timed_backup "$DST_NOCS" false)
echo "checksum=false no-op re-sync: ${T_RESYNC_NOCS}s"

echo
echo "== ACCURACY: content changed, mtime forced nanosecond-identical to dst =="

accuracy_test() {
  local dst="$1" checksum="$2"
  local target="$dst/file_1.bin"
  # Grab dst's exact (nanosecond) mtime via Python, since shell `touch -t`
  # is only second-precision — not tight enough to prove size+modtime
  # can't see a content-only change.
  local dst_mtime
  dst_mtime=$(python3 -c "import os; print(os.stat('$target').st_mtime)")

  # Overwrite src's corresponding file with different content, same size.
  dd if=/dev/urandom of="$SRC/file_1.bin" bs=1024 count="$FILE_SIZE_KB" 2>/dev/null
  python3 -c "import os; os.utime('$SRC/file_1.bin', (os.path.getatime('$SRC/file_1.bin'), $dst_mtime))"

  local before_hash after_hash
  before_hash=$(shasum -a 256 "$target" | awk '{print $1}')

  "$BIN" backup "$SRC" "$dst" --checksum "$checksum" >/dev/null 2>&1

  after_hash=$(shasum -a 256 "$target" | awk '{print $1}')
  if [ "$before_hash" = "$after_hash" ]; then
    echo "SKIPPED (destination unchanged)"
  else
    echo "RE-UPLOADED (destination content changed)"
  fi
}

echo -n "checksum=true : "
accuracy_test "$DST_CS" true
echo -n "checksum=false: "
accuracy_test "$DST_NOCS" false

echo
echo "== summary =="
printf "%-24s %12s %12s\n" "" "checksum" "no-checksum"
printf "%-24s %12s %12s\n" "fresh copy" "${T_FRESH_CS}s" "${T_FRESH_NOCS}s"
printf "%-24s %12s %12s\n" "no-op re-sync" "${T_RESYNC_CS}s" "${T_RESYNC_NOCS}s"
