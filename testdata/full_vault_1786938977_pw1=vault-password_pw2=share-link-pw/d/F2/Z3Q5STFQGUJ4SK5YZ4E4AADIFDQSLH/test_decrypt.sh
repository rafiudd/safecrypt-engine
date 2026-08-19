#!/bin/bash
# Auto-generated decryption test script
# Generated: 1786938981
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TESTDATA_DIR="$(cd "$SCRIPT_DIR" && while [ ! -f ncryptor-sample ] && [ "$PWD" != / ]; do cd ..; done; pwd)"
BIN="$TESTDATA_DIR/ncryptor-sample"

if [ ! -x "$BIN" ]; then
  echo "ERROR: Binary not found at $BIN"
  echo "Run: cargo build --release && cp target/release/ncryptor-sample testdata/"
  exit 1
fi

echo "=== nCryptor v2 Decryption Test ==="
echo "Directory: $SCRIPT_DIR"
echo "Binary:    $BIN"
echo "Passwords:"
echo "  - vault-password"
echo "  - share-link-pw"
echo ""

echo "--- Encrypted files ---"
find "$SCRIPT_DIR" \( -name '*.nc' -o -name '*.c9r' \) -not -name 'dir.c9r' -exec ls -lh {} \; 2>/dev/null || true
echo ""

echo "--- File info (via ncryptor-sample info) ---"
for f in $(find "$SCRIPT_DIR" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do
  [ -f "$f" ] || continue
  "$BIN" info "$f"
  echo ""
done

echo "--- File mapping ---"
echo "  -H-rRqOF9XZFOXgrfMsUx45r8TrHpN8Z.c9r → test.pdf"
echo "  -wkAmzcksfCBclkEBtusvCB-dmu9SCHRXdI=.c9r → readme.txt"
echo "  yFqL2dsVHNKCjzqC2pvTvxsSj8AWjVzk.c9r → data.bin"
echo ""

TMPDIR=$(mktemp -d)
PASS=0
FAIL=0

echo "--- Decrypt with password: vault-password ---"
for f in $(find "$SCRIPT_DIR" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do
  [ -f "$f" ] || continue
  BASENAME=$(basename "$f")
  OUTFILE="$TMPDIR/${BASENAME}.vault-password.decrypted"
  if "$BIN" decrypt "$f" "$OUTFILE" --password "vault-password"; then
    SIZE=$(wc -c < "$OUTFILE" | tr -d ' ')
    echo "  ✓ $BASENAME → $SIZE bytes"
    # Verify content if original exists in testdata
    if [ "$BASENAME" = "-H-rRqOF9XZFOXgrfMsUx45r8TrHpN8Z.c9r" ] && [ -f "$TESTDATA_DIR/test.pdf" ]; then
      if diff -q "$OUTFILE" "$TESTDATA_DIR/test.pdf" > /dev/null 2>&1; then
        echo "    ✓ Content matches test.pdf"
      else
        echo "    ✗ Content DIFFERS from test.pdf"
        FAIL=$((FAIL+1))
      fi
    fi
    if [ "$BASENAME" = "-wkAmzcksfCBclkEBtusvCB-dmu9SCHRXdI=.c9r" ] && [ -f "$TESTDATA_DIR/readme.txt" ]; then
      if diff -q "$OUTFILE" "$TESTDATA_DIR/readme.txt" > /dev/null 2>&1; then
        echo "    ✓ Content matches readme.txt"
      else
        echo "    ✗ Content DIFFERS from readme.txt"
        FAIL=$((FAIL+1))
      fi
    fi
    if [ "$BASENAME" = "yFqL2dsVHNKCjzqC2pvTvxsSj8AWjVzk.c9r" ] && [ -f "$TESTDATA_DIR/data.bin" ]; then
      if diff -q "$OUTFILE" "$TESTDATA_DIR/data.bin" > /dev/null 2>&1; then
        echo "    ✓ Content matches data.bin"
      else
        echo "    ✗ Content DIFFERS from data.bin"
        FAIL=$((FAIL+1))
      fi
    fi
    PASS=$((PASS+1))
  else
    echo "  ✗ $BASENAME FAILED"
    FAIL=$((FAIL+1))
  fi
done
echo ""

echo "--- Decrypt with password: share-link-pw ---"
for f in $(find "$SCRIPT_DIR" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do
  [ -f "$f" ] || continue
  BASENAME=$(basename "$f")
  OUTFILE="$TMPDIR/${BASENAME}.share-link-pw.decrypted"
  if "$BIN" decrypt "$f" "$OUTFILE" --password "share-link-pw"; then
    SIZE=$(wc -c < "$OUTFILE" | tr -d ' ')
    echo "  ✓ $BASENAME → $SIZE bytes"
    # Verify content if original exists in testdata
    if [ "$BASENAME" = "-H-rRqOF9XZFOXgrfMsUx45r8TrHpN8Z.c9r" ] && [ -f "$TESTDATA_DIR/test.pdf" ]; then
      if diff -q "$OUTFILE" "$TESTDATA_DIR/test.pdf" > /dev/null 2>&1; then
        echo "    ✓ Content matches test.pdf"
      else
        echo "    ✗ Content DIFFERS from test.pdf"
        FAIL=$((FAIL+1))
      fi
    fi
    if [ "$BASENAME" = "-wkAmzcksfCBclkEBtusvCB-dmu9SCHRXdI=.c9r" ] && [ -f "$TESTDATA_DIR/readme.txt" ]; then
      if diff -q "$OUTFILE" "$TESTDATA_DIR/readme.txt" > /dev/null 2>&1; then
        echo "    ✓ Content matches readme.txt"
      else
        echo "    ✗ Content DIFFERS from readme.txt"
        FAIL=$((FAIL+1))
      fi
    fi
    if [ "$BASENAME" = "yFqL2dsVHNKCjzqC2pvTvxsSj8AWjVzk.c9r" ] && [ -f "$TESTDATA_DIR/data.bin" ]; then
      if diff -q "$OUTFILE" "$TESTDATA_DIR/data.bin" > /dev/null 2>&1; then
        echo "    ✓ Content matches data.bin"
      else
        echo "    ✗ Content DIFFERS from data.bin"
        FAIL=$((FAIL+1))
      fi
    fi
    PASS=$((PASS+1))
  else
    echo "  ✗ $BASENAME FAILED"
    FAIL=$((FAIL+1))
  fi
done
echo ""

echo "--- Verify wrong password rejected ---"
for f in $(find "$SCRIPT_DIR" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do
  [ -f "$f" ] || continue
  BASENAME=$(basename "$f")
  if "$BIN" decrypt "$f" "$TMPDIR/should_fail" --password "WRONG-PASSWORD-12345" 2>/dev/null; then
    echo "  ✗ $BASENAME: WRONG password was ACCEPTED (security failure!)"
    FAIL=$((FAIL+1))
  else
    echo "  ✓ $BASENAME: wrong password correctly rejected"
    PASS=$((PASS+1))
  fi
  break  # only need to test one file
done
echo ""

echo "--- Re-encrypt roundtrip test ---"
for f in $(find "$SCRIPT_DIR" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do
  [ -f "$f" ] || continue
  BASENAME=$(basename "$f")
  "$BIN" decrypt "$f" "$TMPDIR/roundtrip_plain" --password "vault-password"
  "$BIN" encrypt "$TMPDIR/roundtrip_plain" "$TMPDIR/roundtrip_enc" --password "vault-password"
  "$BIN" decrypt "$TMPDIR/roundtrip_enc" "$TMPDIR/roundtrip_verify" --password "vault-password"
  if diff -q "$TMPDIR/roundtrip_plain" "$TMPDIR/roundtrip_verify" > /dev/null 2>&1; then
    echo "  ✓ $BASENAME: decrypt → re-encrypt → decrypt roundtrip OK"
    PASS=$((PASS+1))
  else
    echo "  ✗ $BASENAME: roundtrip FAILED"
    FAIL=$((FAIL+1))
  fi
  break  # only need to test one file
done
echo ""

# Cleanup
rm -rf "$TMPDIR"

echo "=== Results: $PASS passed, $FAIL failed ==="
if [ $FAIL -gt 0 ]; then
  exit 1
fi
