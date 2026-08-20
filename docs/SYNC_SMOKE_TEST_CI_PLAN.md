# Wire `smoke_test.sh` into CI's "Smoke test" step

## Issue

`safecrypt-sync/smoke_test.sh` already covers the full AES-256-GCM path —
backup, restore, wrong-password rejection, destination-ciphertext check —
25 checks total. But `.github/workflows/sync.yml`'s "Smoke test" step only
runs:

```bash
./target/release/sync-cli remotes list
```

That's a single subcommand invocation. It doesn't exercise `smoke_test.sh`
at all, so CI is effectively blind to the 25 checks that already exist in
the repo — a regression in backup/restore/encryption could pass CI green.

## Plan

### 1. Add a preflight check to `smoke_test.sh`

Insert right after the `pass()`/`fail()` function definitions
(`safecrypt-sync/smoke_test.sh`), before the `== build ==` section:

```bash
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
```

Rationale: if `cargo` or `jq` is missing, later steps (build, JSONL
assertions) fail in ways that are hard to diagnose. Fail fast with a clear
message instead.

### 2. Point the CI "Smoke test" step at the script

In `.github/workflows/sync.yml`, replace:

```yaml
- name: Smoke test
  if: steps.token.outputs.present == 'true'
  timeout-minutes: 2
  working-directory: safecrypt-sync/sync-cli
  run: ./target/release/sync-cli remotes list
```

with:

```yaml
- name: Smoke test
  if: steps.token.outputs.present == 'true'
  timeout-minutes: 2
  working-directory: safecrypt-sync
  run: ./smoke_test.sh
```

Notes:
- `jq` is preinstalled on GitHub-hosted macOS runners — no extra install
  step needed.
- `smoke_test.sh` builds its own debug binary internally
  (`cargo build --quiet` inside `sync-cli/`) — it does **not** reuse the
  `--release` binary the "Build sync-cli" step already produced earlier in
  the workflow. Functionally fine (duplicate build cost, ~seconds), but
  worth knowing if the workflow gets trimmed later — e.g. by adding a
  `SMOKE_BIN=./target/release/sync-cli` override to `smoke_test.sh` to skip
  the redundant build.
- Keep the `timeout-minutes: 2` budget in mind: the script now also does a
  `cargo build`, so if the debug build is ever slow on a cold cache this
  budget may need bumping. Not expected to be an issue given
  `Swatinem/rust-cache@v2` is already configured for this job.

## Acceptance criteria

A CI run on `sync.yml` shows all `smoke_test.sh` checks passing (25 today),
not just a bare `remotes list` call — visible in the "Smoke test" step log
as a series of `ok  - ...` lines with a final pass/fail summary, `0` fails.

## Files touched

- `safecrypt-sync/smoke_test.sh` — add preflight block
- `.github/workflows/sync.yml` — swap the "Smoke test" step's
  `working-directory` and `run` command
