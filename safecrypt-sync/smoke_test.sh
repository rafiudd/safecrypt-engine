#!/usr/bin/env bash
# Smoke test for sync-cli — exercises every CLI subcommand end-to-end
# against the real librclone engine (no mocks). Local-to-local paths only,
# so it never touches real cloud accounts; run manually against a real
# remote for that (see README.md).
#
# Usage: ./smoke_test.sh

set -u
cd "$(dirname "$0")/sync-cli"

PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); echo "  ok  - $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL  - $1"; }

echo "== preflight =="
MISSING=0
for tool in cargo jq; do
  if command -v "$tool" >/dev/null 2>&1; then
    pass "$tool is on PATH"
  else
    fail "$tool is on PATH"
    MISSING=1
  fi
done
if [ "$MISSING" -eq 1 ]; then
  echo "Required tool(s) missing — aborting before running anything that would just cascade into confusing failures."
  exit 1
fi

echo "== build =="
if cargo build --quiet 2>/tmp/sync_cli_build.log; then
  pass "cargo build"
else
  fail "cargo build"
  cat /tmp/sync_cli_build.log
  echo "Build failed, aborting."
  exit 1
fi

BIN=./target/debug/sync-cli
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

SRC="$WORK/src"
DST="$WORK/dst"
RESTORE="$WORK/restore"
mkdir -p "$SRC"
echo "smoke test payload $(date +%s)" > "$SRC/hello.txt"

echo
echo "== backup without SYNC_ENCRYPT_PASS (error path — encryption is mandatory) =="
NOPASS_OUT=$(env -u SYNC_ENCRYPT_PASS "$BIN" backup "$SRC" "$WORK/dst-nopass" 2>/dev/null)
NOPASS_EXIT=$?
if [ "$NOPASS_EXIT" -ne 0 ]; then
  pass "backup without SYNC_ENCRYPT_PASS exits non-zero"
else
  fail "backup without SYNC_ENCRYPT_PASS exits non-zero (got $NOPASS_EXIT)"
fi
if echo "$NOPASS_OUT" | jq -e '.event == "error"' >/dev/null 2>&1; then
  pass "backup without SYNC_ENCRYPT_PASS emits a structured JSONL error (not a panic)"
else
  fail "backup without SYNC_ENCRYPT_PASS emits a structured JSONL error (got: $NOPASS_OUT)"
fi

export SYNC_ENCRYPT_PASS="smoke-test-password-$(date +%s)"

echo
echo "== backup (local-to-local, AES-256-GCM encrypted) =="
BACKUP_OUT=$("$BIN" backup "$SRC" "$DST" 2>/dev/null)
BACKUP_EXIT=$?

if [ "$BACKUP_EXIT" -eq 0 ]; then
  pass "backup exits 0"
else
  fail "backup exits 0 (got $BACKUP_EXIT)"
fi

if echo "$BACKUP_OUT" | jq -e 'select(.event == "started")' >/dev/null 2>&1; then
  pass "backup emits a started event"
else
  fail "backup emits a started event"
fi

if echo "$BACKUP_OUT" | jq -e 'select(.event == "completed" and .success == true)' >/dev/null 2>&1; then
  pass "backup emits completed(success=true)"
else
  fail "backup emits completed(success=true)"
fi

if [ -f "$DST/hello.txt.syncgcm" ] && ! diff -q "$SRC/hello.txt" "$DST/hello.txt.syncgcm" >/dev/null 2>&1; then
  pass "destination holds ciphertext (.syncgcm, not matching plaintext)"
else
  fail "destination holds ciphertext (.syncgcm, not matching plaintext)"
fi

echo
echo "== restore (decrypts back to the original) =="
RESTORE_OUT=$("$BIN" backup "$RESTORE" "$DST" --restore 2>/dev/null)
RESTORE_EXIT=$?

if [ "$RESTORE_EXIT" -eq 0 ]; then
  pass "restore exits 0"
else
  fail "restore exits 0 (got $RESTORE_EXIT)"
fi

if echo "$RESTORE_OUT" | jq -e 'select(.event == "completed" and .success == true)' >/dev/null 2>&1; then
  pass "restore emits completed(success=true)"
else
  fail "restore emits completed(success=true)"
fi

if diff -q "$SRC/hello.txt" "$RESTORE/hello.txt" >/dev/null 2>&1; then
  pass "restored content matches original source exactly"
else
  fail "restored content matches original source exactly"
fi

echo
echo "== restore with the wrong password (error path) =="
WRONGPASS_OUT=$(SYNC_ENCRYPT_PASS="definitely-not-it" "$BIN" backup "$WORK/restore-wrong" "$DST" --restore 2>/dev/null)
WRONGPASS_EXIT=$?
if [ "$WRONGPASS_EXIT" -ne 0 ]; then
  pass "restore with wrong password exits non-zero"
else
  fail "restore with wrong password exits non-zero (got $WRONGPASS_EXIT)"
fi
if echo "$WRONGPASS_OUT" | jq -e '.event == "error"' >/dev/null 2>&1; then
  pass "restore with wrong password emits a structured JSONL error (not silent corruption)"
else
  fail "restore with wrong password emits a structured JSONL error (got: $WRONGPASS_OUT)"
fi

# NOTE: `status <job-id>` can only see jobs started by the *same process* —
# librclone's job registry is in-memory per-process, so a job started by one
# `sync-cli backup` invocation is invisible to a separate `sync-cli status`
# invocation (new process, empty registry). There is currently no way to
# poll a backup's status from outside the process that started it. Also:
# job id 1 specifically returns a phantom finished:false record in a fresh
# registry instead of erroring (any other unused id errors correctly) — avoid
# it when picking a "nonexistent job" id to test against.

echo
echo "== status 1 in a fresh process (documents the phantom-job-1 quirk) =="
PHANTOM_OUT=$("$BIN" status 1 2>/dev/null)
if echo "$PHANTOM_OUT" | jq -e '.finished == false and .id == 1' >/dev/null 2>&1; then
  pass "job 1 is a known phantom record in a fresh registry (not a real job)"
else
  fail "job 1's phantom-record shape changed — re-check this quirk (got: $PHANTOM_OUT)"
fi

echo
echo "== status <job-id> (nonexistent job in a fresh process — error path) =="
BAD_STATUS_OUT=$("$BIN" status 999999999 2>/dev/null)
BAD_STATUS_EXIT=$?
if [ "$BAD_STATUS_EXIT" -ne 0 ]; then
  pass "status on bad job-id exits non-zero"
else
  fail "status on bad job-id exits non-zero (got $BAD_STATUS_EXIT)"
fi
if echo "$BAD_STATUS_OUT" | jq -e '.event == "error"' >/dev/null 2>&1; then
  pass "status on bad job-id emits a structured JSONL error (not a panic)"
else
  fail "status on bad job-id emits a structured JSONL error (got: $BAD_STATUS_OUT)"
fi

echo
echo "== remotes list =="
REMOTES_OUT=$("$BIN" remotes list 2>/dev/null)
REMOTES_EXIT=$?
if [ "$REMOTES_EXIT" -eq 0 ]; then
  pass "remotes list exits 0"
else
  fail "remotes list exits 0 (got $REMOTES_EXIT)"
fi
if [ -z "$REMOTES_OUT" ] || echo "$REMOTES_OUT" | jq -e 'has("remote")' >/dev/null 2>&1; then
  pass "remotes list output is well-formed JSONL"
else
  fail "remotes list output is well-formed JSONL (got: $REMOTES_OUT)"
fi

echo
echo "== remotes browse (first configured remote's root) =="
FIRST_REMOTE=$(echo "$REMOTES_OUT" | jq -rs '[.[] | .remote][0] // empty')
if [ -z "$FIRST_REMOTE" ]; then
  echo "  skip - no remotes configured on this machine"
else
  BROWSE_OUT=$("$BIN" remotes browse "$FIRST_REMOTE:" 2>/dev/null)
  BROWSE_EXIT=$?
  if [ "$BROWSE_EXIT" -eq 0 ]; then
    pass "remotes browse $FIRST_REMOTE: exits 0"
  else
    fail "remotes browse $FIRST_REMOTE: exits 0 (got $BROWSE_EXIT)"
  fi
  if [ -z "$BROWSE_OUT" ] || echo "$BROWSE_OUT" | jq -es 'all(.[]; has("name") and has("is_dir"))' >/dev/null 2>&1; then
    pass "remotes browse output is well-formed JSONL"
  else
    fail "remotes browse output is well-formed JSONL (got: $BROWSE_OUT)"
  fi
fi

echo
echo "== remotes browse <unknown remote> (error path) =="
BAD_BROWSE_OUT=$("$BIN" remotes browse does-not-exist-smoke-test: 2>/dev/null)
BAD_BROWSE_EXIT=$?
if [ "$BAD_BROWSE_EXIT" -ne 0 ]; then
  pass "remotes browse on unknown remote exits non-zero"
else
  fail "remotes browse on unknown remote exits non-zero (got $BAD_BROWSE_EXIT)"
fi
if echo "$BAD_BROWSE_OUT" | jq -e '.event == "error"' >/dev/null 2>&1; then
  pass "remotes browse on unknown remote emits a structured JSONL error (not a panic)"
else
  fail "remotes browse on unknown remote emits a structured JSONL error (got: $BAD_BROWSE_OUT)"
fi

echo
echo "== remotes about <unknown remote> (error path) =="
BAD_ABOUT_OUT=$("$BIN" remotes about does-not-exist-smoke-test 2>/dev/null)
BAD_ABOUT_EXIT=$?
if [ "$BAD_ABOUT_EXIT" -ne 0 ]; then
  pass "remotes about on unknown remote exits non-zero"
else
  fail "remotes about on unknown remote exits non-zero (got $BAD_ABOUT_EXIT)"
fi
if echo "$BAD_ABOUT_OUT" | jq -e '.event == "error"' >/dev/null 2>&1; then
  pass "remotes about on unknown remote emits a structured JSONL error (not a panic)"
else
  fail "remotes about on unknown remote emits a structured JSONL error (got: $BAD_ABOUT_OUT)"
fi

echo
echo "== summary =="
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
